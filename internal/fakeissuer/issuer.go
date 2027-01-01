// Package fakeissuer is a local OIDC-style issuer for tests and the offline demo.
package fakeissuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Issuer is a local OIDC-style issuer for tests and the offline demo.
type Issuer struct {
	Issuer string
	KID    string
	priv   *ecdsa.PrivateKey
}

// New generates an ES256 issuer.
func New(issuer string) (*Issuer, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	x, y, err := uncompressedXY(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(x),
		base64.RawURLEncoding.EncodeToString(y),
	)
	return &Issuer{Issuer: issuer, KID: thumbprint(canon), priv: priv}, nil
}

// Public returns the ECDSA public key.
func (i *Issuer) Public() *ecdsa.PublicKey { return &i.priv.PublicKey }

// Handler serves discovery and JWKS.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.handleDiscovery)
	mux.HandleFunc("GET /jwks", i.handleJWKS)
	return mux
}

func (i *Issuer) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":   i.Issuer,
		"jwks_uri": stringsTrim(i.Issuer) + "/jwks",
	})
}

func (i *Issuer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	raw, err := i.JWKS()
	if err != nil {
		http.Error(w, "jwks", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// JWKS returns the public JWKS document.
func (i *Issuer) JWKS() ([]byte, error) {
	x, y, err := uncompressedXY(&i.priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "EC",
			"crv": "P-256",
			"kid": i.KID,
			"use": "sig",
			"alg": "ES256",
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
		}},
	})
}

// Mint signs a JWT with the given claims. Standard time claims are filled when missing.
func (i *Issuer) Mint(claims jwt.MapClaims, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = i.Issuer
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = now.Unix()
	}
	if _, ok := claims["nbf"]; !ok {
		claims["nbf"] = now.Unix()
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = now.Add(ttl).Unix()
	}
	if _, ok := claims["jti"]; !ok {
		claims["jti"] = randomID()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = i.KID
	tok.Header["typ"] = "JWT"
	return tok.SignedString(i.priv)
}

// MintAccess signs an RFC 9068-style access token.
func (i *Issuer) MintAccess(claims jwt.MapClaims, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = i.Issuer
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = now.Unix()
	}
	if _, ok := claims["nbf"]; !ok {
		claims["nbf"] = now.Unix()
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = now.Add(ttl).Unix()
	}
	if _, ok := claims["jti"]; !ok {
		claims["jti"] = randomID()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = i.KID
	tok.Header["typ"] = "at+jwt"
	return tok.SignedString(i.priv)
}

// SignWithHeader signs claims with a custom header, used for negative tests.
func (i *Issuer) SignWithHeader(header map[string]any, claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	return tok.SignedString(i.priv)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func stringsTrim(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func uncompressedXY(pub *ecdsa.PublicKey) ([]byte, []byte, error) {
	raw, err := pub.Bytes()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, nil, fmt.Errorf("unexpected P-256 encoding")
	}
	return raw[1:33], raw[33:], nil
}

func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
