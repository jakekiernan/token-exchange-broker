// Package jwtin verifies inbound subject and actor JWTs.
package jwtin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
)

// Token is a verified subject or actor JWT.
type Token struct {
	Raw       string
	Issuer    string
	IssuerID  string
	Kind      string
	Subject   string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time
	ID        string
	Claims    map[string]any
	Act       *Act
}

// Act is a nested RFC 8693 actor claim.
type Act struct {
	Subject string `json:"sub"`
	Issuer  string `json:"iss,omitempty"`
	Act     *Act   `json:"act,omitempty"`
}

// Depth is the number of nested act nodes, including a.
func (a *Act) Depth() int {
	n := 0
	for cur := a; cur != nil; cur = cur.Act {
		n++
	}
	return n
}

// Verifier checks inbound JWTs against configured issuers and broker keys.
type Verifier struct {
	cfg   *config.Config
	jwks  *jwks.Fetcher
	keys  *keys.Manager
	clock clock.Clock
	skew  time.Duration
}

// New returns a Verifier. A nil clock uses the system clock.
func New(cfg *config.Config, fetcher *jwks.Fetcher, km *keys.Manager, clk clock.Clock) *Verifier {
	if clk == nil {
		clk = clock.Real{}
	}
	return &Verifier{
		cfg:   cfg,
		jwks:  fetcher,
		keys:  km,
		clock: clk,
		skew:  cfg.ClockSkew.Duration(),
	}
}

// Verify checks signature, issuer, audience, alg, and required claims.
// Token-supplied key URLs (jku, x5u, jwk) are rejected so verification
// cannot be redirected to an attacker-controlled JWKS.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Token, error) {
	if raw == "" || strings.Count(raw, ".") != 2 {
		return nil, fmt.Errorf("malformed token")
	}
	header, err := parseHeader(raw)
	if err != nil {
		return nil, err
	}
	if _, ok := header["jku"]; ok {
		return nil, fmt.Errorf("jku is not accepted")
	}
	if _, ok := header["x5u"]; ok {
		return nil, fmt.Errorf("x5u is not accepted")
	}
	if _, ok := header["jwk"]; ok {
		return nil, fmt.Errorf("embedded jwk is not accepted")
	}
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if alg == "" || alg == "none" || strings.HasPrefix(alg, "HS") {
		return nil, fmt.Errorf("unacceptable alg")
	}
	if kid == "" {
		return nil, fmt.Errorf("missing kid")
	}

	unverified, err := peekClaims(raw)
	if err != nil {
		return nil, err
	}
	iss, _ := unverified["iss"].(string)
	if iss == "" {
		return nil, fmt.Errorf("missing iss")
	}

	var (
		pub         any
		keyAlg      string
		issuer      *config.TrustedIssuer
		kind        string
		issuerID    string
		wantAud     string
		requireTyp  string
		allowedAlgs []string
	)

	if iss == v.cfg.Issuer {
		key := v.keys.Lookup(kid)
		if key == nil {
			return nil, fmt.Errorf("unknown kid")
		}
		pub = key.Public
		keyAlg = key.Alg
		kind = "broker"
		issuerID = "broker"
		requireTyp = "at+jwt"
		allowedAlgs = []string{v.cfg.SigningAlg}
	} else {
		issuer = v.cfg.IssuerByISS(iss)
		if issuer == nil {
			return nil, fmt.Errorf("untrusted issuer")
		}
		resolved, err := v.jwks.Resolve(ctx, issuer, kid)
		if err != nil {
			return nil, err
		}
		pub = resolved.Public
		keyAlg = resolved.Alg
		kind = issuer.Kind
		issuerID = issuer.ID
		wantAud = issuer.Audience
		requireTyp = issuer.RequireTyp
		allowedAlgs = issuer.Algorithms
	}

	if !contains(allowedAlgs, alg) {
		return nil, fmt.Errorf("alg not allowed for issuer")
	}
	if keyAlg != "" && keyAlg != alg {
		return nil, fmt.Errorf("algorithm does not match jwk")
	}
	if requireTyp != "" {
		typ, _ := header["typ"].(string)
		if typ != requireTyp && typ != "application/"+requireTyp {
			return nil, fmt.Errorf("unexpected typ")
		}
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods(allowedAlgs),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(v.skew),
		jwt.WithTimeFunc(v.clock.Now),
	)
	claims := jwt.MapClaims{}
	_, err = parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != alg {
			return nil, fmt.Errorf("alg mismatch")
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}

	gotIss, _ := claims["iss"].(string)
	if gotIss != iss {
		return nil, fmt.Errorf("issuer mismatch")
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, fmt.Errorf("missing sub")
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, fmt.Errorf("missing jti")
	}
	auds := audiences(claims["aud"])
	if len(auds) == 0 {
		return nil, fmt.Errorf("missing aud")
	}
	if iss == v.cfg.Issuer {
		if !contains(auds, v.cfg.Audience) {
			return nil, fmt.Errorf("audience mismatch")
		}
	} else if !contains(auds, wantAud) {
		return nil, fmt.Errorf("audience mismatch")
	}

	exp, err := numericTime(claims["exp"])
	if err != nil {
		return nil, fmt.Errorf("invalid exp")
	}
	if claims["iat"] == nil {
		return nil, fmt.Errorf("missing iat")
	}
	iat, err := numericTime(claims["iat"])
	if err != nil {
		return nil, fmt.Errorf("invalid iat")
	}

	act, err := parseAct(claims["act"])
	if err != nil {
		return nil, err
	}

	return &Token{
		Raw:       raw,
		Issuer:    iss,
		IssuerID:  issuerID,
		Kind:      kind,
		Subject:   sub,
		Audience:  auds,
		ExpiresAt: exp,
		IssuedAt:  iat,
		ID:        jti,
		Claims:    claims,
		Act:       act,
	}, nil
}

func parseHeader(raw string) (map[string]any, error) {
	seg, _, _ := strings.Cut(raw, ".")
	body, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, fmt.Errorf("malformed header")
	}
	var header map[string]any
	if err := json.Unmarshal(body, &header); err != nil {
		return nil, fmt.Errorf("malformed header")
	}
	return header, nil
}

func peekClaims(raw string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("malformed payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("malformed payload")
	}
	return claims, nil
}

func audiences(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	default:
		return nil
	}
}

func numericTime(v any) (time.Time, error) {
	n, ok := v.(float64)
	if !ok {
		return time.Time{}, fmt.Errorf("not a numeric date")
	}
	return time.Unix(int64(n), 0).UTC(), nil
}

func parseAct(v any) (*Act, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("invalid act")
	}
	var act Act
	if err := json.Unmarshal(raw, &act); err != nil {
		return nil, fmt.Errorf("invalid act")
	}
	if err := validateAct(&act, 0); err != nil {
		return nil, err
	}
	return &act, nil
}

func validateAct(a *Act, depth int) error {
	if a == nil {
		return nil
	}
	if depth >= 16 {
		return fmt.Errorf("act chain too deep")
	}
	if a.Subject == "" {
		return fmt.Errorf("act.sub is required")
	}
	return validateAct(a.Act, depth+1)
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
