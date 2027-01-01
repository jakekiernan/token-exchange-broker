// Package issue mints RFC 9068 JWT access tokens.
package issue

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/jwtin"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
)

const tokenType = "at+jwt"

// Claims is an RFC 9068 access token payload.
type Claims struct {
	jwt.RegisteredClaims
	ClientID string     `json:"client_id"`
	Scope    string     `json:"scope"`
	Act      *jwtin.Act `json:"act,omitempty"`
}

// Params are the inputs for one issued token.
type Params struct {
	Issuer     string
	Subject    string
	Audience   string
	ClientID   string
	Scope      string
	TTL        time.Duration
	Now        time.Time
	SubjectExp time.Time
	ActorExp   time.Time
	Act        *jwtin.Act
}

// Mint signs an access token. Lifetime is capped by SubjectExp and ActorExp
// so a downstream token cannot outlive the assertions that authorized it.
func Mint(key *keys.Key, p Params) (string, string, time.Duration, error) {
	ttl := p.TTL
	if !p.SubjectExp.IsZero() {
		remain := p.SubjectExp.Sub(p.Now)
		if remain < ttl {
			ttl = remain
		}
	}
	if !p.ActorExp.IsZero() {
		remain := p.ActorExp.Sub(p.Now)
		if remain < ttl {
			ttl = remain
		}
	}
	if ttl < time.Second {
		return "", "", 0, fmt.Errorf("subject token expires too soon")
	}
	jti, err := randomID()
	if err != nil {
		return "", "", 0, err
	}
	method, err := signingMethod(key.Alg)
	if err != nil {
		return "", "", 0, err
	}
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    p.Issuer,
			Subject:   p.Subject,
			Audience:  jwt.ClaimStrings{p.Audience},
			ExpiresAt: jwt.NewNumericDate(p.Now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(p.Now),
			NotBefore: jwt.NewNumericDate(p.Now),
			ID:        jti,
		},
		ClientID: p.ClientID,
		Scope:    p.Scope,
		Act:      p.Act,
	}
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = tokenType
	tok.Header["kid"] = key.KID
	raw, err := tok.SignedString(key.Signer)
	if err != nil {
		return "", "", 0, err
	}
	return raw, jti, ttl, nil
}

func signingMethod(alg string) (jwt.SigningMethod, error) {
	switch alg {
	case config.AlgES256:
		return jwt.SigningMethodES256, nil
	case config.AlgRS256:
		return jwt.SigningMethodRS256, nil
	default:
		return nil, fmt.Errorf("unsupported alg")
	}
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
