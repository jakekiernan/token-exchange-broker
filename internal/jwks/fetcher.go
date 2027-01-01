// Package jwks fetches and caches issuer JWKS documents.
package jwks

import (
	"context"
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
)

const (
	maxBody       = 1 << 20
	defaultTTL    = 5 * time.Minute
	minRefreshGap = 15 * time.Second
)

// Key is a verification key resolved from a JWKS.
type Key struct {
	KID    string
	Alg    string
	Public crypto.PublicKey
}

// Fetcher caches JWKS documents for trusted issuers.
type Fetcher struct {
	client *http.Client
	ttl    time.Duration
	mu     sync.Mutex
	cache  map[string]*entry
}

type entry struct {
	keys      map[string]Key
	fetched   time.Time
	jwksURL   string
	issuer    string
	discovery string
}

// New returns a Fetcher. Redirects are refused.
func New(client *http.Client) *Fetcher {
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Fetcher{client: client, ttl: defaultTTL, cache: map[string]*entry{}}
}

// Resolve returns the key for kid, refreshing the issuer JWKS when needed.
func (f *Fetcher) Resolve(ctx context.Context, iss *config.TrustedIssuer, kid string) (Key, error) {
	if kid == "" {
		return Key{}, fmt.Errorf("missing kid")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ent, err := f.ensureLocked(ctx, iss, false)
	if err != nil {
		return Key{}, err
	}
	if k, ok := ent.keys[kid]; ok {
		return k, nil
	}
	ent, err = f.ensureLocked(ctx, iss, true)
	if err != nil {
		return Key{}, err
	}
	k, ok := ent.keys[kid]
	if !ok {
		return Key{}, fmt.Errorf("unknown kid")
	}
	return k, nil
}

func (f *Fetcher) ensureLocked(ctx context.Context, iss *config.TrustedIssuer, force bool) (*entry, error) {
	ent := f.cache[iss.Issuer]
	now := time.Now()
	if ent != nil && !force && now.Sub(ent.fetched) < f.ttl {
		return ent, nil
	}
	if ent != nil && force && now.Sub(ent.fetched) < minRefreshGap {
		return ent, nil
	}
	jwksURL := iss.JWKSURL
	if jwksURL == "" {
		discovered, err := f.discover(ctx, iss)
		if err != nil {
			return nil, err
		}
		jwksURL = discovered
	}
	if err := config.CheckFetchURL(jwksURL); err != nil {
		return nil, err
	}
	keys, err := f.fetchJWKS(ctx, jwksURL, iss.Algorithms)
	if err != nil {
		return nil, err
	}
	ent = &entry{keys: keys, fetched: now, jwksURL: jwksURL, issuer: iss.Issuer, discovery: iss.DiscoveryURL}
	f.cache[iss.Issuer] = ent
	return ent, nil
}

func (f *Fetcher) discover(ctx context.Context, iss *config.TrustedIssuer) (string, error) {
	if iss.DiscoveryURL == "" {
		return "", fmt.Errorf("no jwks_url or discovery_url")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iss.DiscoveryURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovery status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", err
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", err
	}
	if doc.Issuer != iss.Issuer {
		return "", fmt.Errorf("discovery issuer mismatch")
	}
	if doc.JWKSURI == "" {
		return "", fmt.Errorf("discovery missing jwks_uri")
	}
	return doc.JWKSURI, nil
}

func (f *Fetcher) fetchJWKS(ctx context.Context, jwksURL string, algs []string) (map[string]Key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := map[string]Key{}
	for _, jwk := range doc.Keys {
		kid, _ := jwk["kid"].(string)
		alg, _ := jwk["alg"].(string)
		use, _ := jwk["use"].(string)
		if kid == "" || (use != "" && use != "sig") {
			continue
		}
		if alg == "" {
			alg = inferAlg(jwk)
		}
		if !allowed(algs, alg) {
			continue
		}
		pub, err := parseJWK(jwk, alg)
		if err != nil {
			continue
		}
		out[kid] = Key{KID: kid, Alg: alg, Public: pub}
	}
	return out, nil
}

func inferAlg(jwk map[string]any) string {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		return config.AlgES256
	case "RSA":
		return config.AlgRS256
	default:
		return ""
	}
}

func parseJWK(jwk map[string]any, alg string) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch {
	case alg == config.AlgES256 && kty == "EC":
		crv, _ := jwk["crv"].(string)
		if crv != "" && crv != "P-256" {
			return nil, fmt.Errorf("unsupported curve")
		}
		x, err := decodeB64(jwk["x"])
		if err != nil {
			return nil, err
		}
		y, err := decodeB64(jwk["y"])
		if err != nil {
			return nil, err
		}
		return keys.ParseP256(x, y)
	case alg == config.AlgRS256 && kty == "RSA":
		n, err := decodeB64(jwk["n"])
		if err != nil {
			return nil, err
		}
		eBytes, err := decodeB64(jwk["e"])
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 + int(b)
		}
		if e < 3 {
			return nil, fmt.Errorf("invalid rsa exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: e}, nil
	default:
		return nil, fmt.Errorf("jwk does not match alg")
	}
}

func decodeB64(v any) ([]byte, error) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("missing jwk field")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func allowed(list []string, alg string) bool {
	for _, a := range list {
		if a == alg {
			return true
		}
	}
	return false
}
