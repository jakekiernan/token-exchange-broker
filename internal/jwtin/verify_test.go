package jwtin

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/fakeissuer"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
)

func TestActDepth(t *testing.T) {
	act := &Act{Subject: "a", Act: &Act{Subject: "b", Act: &Act{Subject: "c"}}}
	if act.Depth() != 3 {
		t.Fatalf("depth %d", act.Depth())
	}
	if (*Act)(nil).Depth() != 0 {
		t.Fatal("nil depth")
	}
}

func TestValidateActRejectsDeepChain(t *testing.T) {
	var act Act
	cur := &act
	for i := 0; i < 17; i++ {
		cur.Subject = "hop"
		cur.Act = &Act{}
		cur = cur.Act
	}
	cur.Subject = "leaf"
	if err := validateAct(&act, 0); err == nil {
		t.Fatal("deep chain accepted")
	}
}

func TestVerifyRejectsUntrustedIssuer(t *testing.T) {
	iss, err := fakeissuer.New("https://trusted.example")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(iss.Handler())
	t.Cleanup(srv.Close)
	iss.Issuer = srv.URL
	dir := t.TempDir()
	km, err := keys.NewManager(dir, config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Issuer:     "https://broker.example",
		Audience:   "https://token-exchange.example/broker",
		ClockSkew:  config.Duration(60 * time.Second),
		SigningAlg: config.AlgES256,
		TrustedIssuers: []config.TrustedIssuer{{
			ID: "github-actions", Kind: config.KindGitHub, Issuer: srv.URL,
			JWKSURL: srv.URL + "/jwks", Audience: "https://token-exchange.example/broker",
			Algorithms: []string{"ES256"},
		}},
	}
	v := New(cfg, jwks.New(srv.Client()), km, clock.Real{})
	raw, err := iss.Mint(jwt.MapClaims{
		"iss": "https://evil.example", "aud": cfg.Audience, "sub": "x",
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), raw); err == nil {
		t.Fatal("untrusted issuer accepted")
	}
}

func TestVerifyTrustedToken(t *testing.T) {
	iss, err := fakeissuer.New("https://trusted.example")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(iss.Handler())
	t.Cleanup(srv.Close)
	iss.Issuer = srv.URL
	km, err := keys.NewManager(t.TempDir(), config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Issuer:     "https://broker.example",
		Audience:   "https://token-exchange.example/broker",
		ClockSkew:  config.Duration(60 * time.Second),
		SigningAlg: config.AlgES256,
		TrustedIssuers: []config.TrustedIssuer{{
			ID: "github-actions", Kind: config.KindGitHub, Issuer: srv.URL,
			JWKSURL: srv.URL + "/jwks", Audience: "https://token-exchange.example/broker",
			Algorithms: []string{"ES256"},
		}},
	}
	v := New(cfg, jwks.New(srv.Client()), km, clock.Real{})
	raw, err := iss.Mint(jwt.MapClaims{
		"aud": cfg.Audience, "sub": "repo:example/payments:environment:production",
		"repository": "example/payments",
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := v.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Subject == "" || tok.ID == "" {
		t.Fatalf("%+v", tok)
	}
}

func TestVerifyRejectsMissingIAT(t *testing.T) {
	iss, err := fakeissuer.New("https://trusted.example")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(iss.Handler())
	t.Cleanup(srv.Close)
	iss.Issuer = srv.URL
	km, err := keys.NewManager(t.TempDir(), config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Issuer:     "https://broker.example",
		Audience:   "https://token-exchange.example/broker",
		ClockSkew:  config.Duration(60 * time.Second),
		SigningAlg: config.AlgES256,
		TrustedIssuers: []config.TrustedIssuer{{
			ID: "github-actions", Kind: config.KindGitHub, Issuer: srv.URL,
			JWKSURL: srv.URL + "/jwks", Audience: "https://token-exchange.example/broker",
			Algorithms: []string{"ES256"},
		}},
	}
	v := New(cfg, jwks.New(srv.Client()), km, clock.Real{})
	raw, err := iss.SignWithHeader(map[string]any{
		"alg": "ES256", "kid": iss.KID, "typ": "JWT",
	}, jwt.MapClaims{
		"iss": srv.URL, "aud": cfg.Audience, "sub": "repo:example/payments:environment:production",
		"jti": "no-iat", "exp": time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), raw); err == nil {
		t.Fatal("token without iat accepted")
	}
}
