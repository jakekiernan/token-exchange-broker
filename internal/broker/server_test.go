package broker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/fakeissuer"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
	"github.com/jakekiernan/token-exchange-broker/internal/policy"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

type harness struct {
	t      *testing.T
	cfg    *config.Config
	github *fakeissuer.Issuer
	spiffe *fakeissuer.Issuer
	broker *httptest.Server
	srv    *Server
	keys   *keys.Manager
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	github, err := fakeissuer.New("https://github.example")
	if err != nil {
		t.Fatal(err)
	}
	spiffe, err := fakeissuer.New("https://spiffe.example")
	if err != nil {
		t.Fatal(err)
	}
	ghSrv := httptest.NewServer(github.Handler())
	spSrv := httptest.NewServer(spiffe.Handler())
	t.Cleanup(ghSrv.Close)
	t.Cleanup(spSrv.Close)
	github.Issuer = ghSrv.URL
	spiffe.Issuer = spSrv.URL

	dir := t.TempDir()
	cfg := &config.Config{
		Listen:         "127.0.0.1:0",
		AdminListen:    "127.0.0.1:0",
		Issuer:         "https://broker.example",
		Audience:       "https://token-exchange.example/broker",
		DataDir:        dir,
		SigningAlg:     config.AlgES256,
		AccessTokenTTL: config.Duration(5 * time.Minute),
		ClockSkew:      config.Duration(60 * time.Second),
		MaxActDepth:    2,
		PolicyFile:     "unused",
		ClientID:       "token-exchange-broker",
		TrustedIssuers: []config.TrustedIssuer{
			{ID: "github-actions", Kind: config.KindGitHub, Issuer: ghSrv.URL, JWKSURL: ghSrv.URL + "/jwks", Audience: "https://token-exchange.example/broker", Algorithms: []string{"ES256"}},
			{ID: "spiffe", Kind: config.KindSPIFFE, Issuer: spSrv.URL, JWKSURL: spSrv.URL + "/jwks", Audience: "https://token-exchange.example/broker", Algorithms: []string{"ES256"}},
		},
		Audiences: []config.Audience{
			{Name: "api://orders", Scopes: []string{"orders:read", "orders:write"}, DefaultScopes: []string{"orders:read"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	km, err := keys.NewManager(dir+"/keys", cfg.SigningAlg, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.Load("../../policies/demo.cedar")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Config: cfg, Keys: km, JWKS: jwks.New(ghSrv.Client()), Policy: engine, AdminToken: "admin-token"})
	if err != nil {
		t.Fatal(err)
	}
	broker := httptest.NewServer(srv.Handler())
	t.Cleanup(broker.Close)
	return &harness{t: t, cfg: cfg, github: github, spiffe: spiffe, broker: broker, srv: srv, keys: km}
}

func (h *harness) githubToken(extra jwt.MapClaims) string {
	h.t.Helper()
	claims := jwt.MapClaims{
		"iss":         h.github.Issuer,
		"aud":         h.cfg.Audience,
		"sub":         "repo:example/payments:environment:production",
		"repository":  "example/payments",
		"environment": "production",
	}
	for k, v := range extra {
		claims[k] = v
	}
	raw, err := h.github.Mint(claims, 2*time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *harness) exchange(form url.Values) (int, map[string]any) {
	h.t.Helper()
	resp, err := http.Post(h.broker.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func exchangeForm(subject string) url.Values {
	form := url.Values{}
	form.Set("grant_type", grantTokenExchange)
	form.Set("subject_token", subject)
	form.Set("subject_token_type", tokenTypeJWT)
	form.Set("audience", "api://orders")
	form.Set("scope", "orders:read")
	return form
}

func TestMetadataAndJWKS(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Get(h.broker.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status %d", resp.StatusCode)
	}
	resp2, err := http.Get(h.broker.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("jwks status %d", resp2.StatusCode)
	}
}

func TestAudienceArrayAccepted(t *testing.T) {
	h := newHarness(t)
	tok := h.githubToken(jwt.MapClaims{"aud": []string{h.cfg.Audience, "https://other.example"}})
	status, out := h.exchange(exchangeForm(tok))
	if status != http.StatusOK {
		t.Fatalf("array audience rejected: %d %v", status, out)
	}
}

func TestImpersonationAllowAndPkgVerify(t *testing.T) {
	h := newHarness(t)
	status, out := h.exchange(exchangeForm(h.githubToken(nil)))
	if status != http.StatusOK {
		t.Fatalf("status %d body %v", status, out)
	}
	raw, _ := out["access_token"].(string)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.srv.handleJWKS(w, r)
	}))
	t.Cleanup(jwksSrv.Close)
	v, err := verify.New(verify.Config{
		Issuer:            h.cfg.Issuer,
		Audience:          "api://orders",
		JWKSURL:           jwksSrv.URL,
		AllowedAlgs:       []string{"ES256"},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := v.Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "repo:example/payments:environment:production" {
		t.Fatalf("sub %s", claims.Subject)
	}
	if !verify.HasAll(claims, "orders:read") {
		t.Fatal("missing scope")
	}
}

func TestNegativeSecurityCases(t *testing.T) {
	h := newHarness(t)

	t.Run("expired", func(t *testing.T) {
		tok := h.githubToken(jwt.MapClaims{
			"exp": time.Now().Add(-2 * time.Minute).Unix(),
			"iat": time.Now().Add(-3 * time.Minute).Unix(),
		})
		status, out := h.exchange(exchangeForm(tok))
		if status == http.StatusOK {
			t.Fatalf("expired token accepted: %v", out)
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		tok := h.githubToken(jwt.MapClaims{"aud": "https://other.example"})
		status, _ := h.exchange(exchangeForm(tok))
		if status == http.StatusOK {
			t.Fatal("accepted")
		}
	})

	t.Run("forged signature", func(t *testing.T) {
		other, err := fakeissuer.New(h.github.Issuer)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := other.Mint(jwt.MapClaims{
			"iss": h.github.Issuer, "aud": h.cfg.Audience,
			"sub":        "repo:example/payments:environment:production",
			"repository": "example/payments", "environment": "production",
			"kid": h.github.KID,
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the trusted kid so the broker verifies with GitHub's key.
		parts := strings.Split(raw, ".")
		header := map[string]any{"alg": "ES256", "kid": h.github.KID, "typ": "JWT"}
		hb, _ := json.Marshal(header)
		forged := base64.RawURLEncoding.EncodeToString(hb) + "." + parts[1] + "." + parts[2]
		status, _ := h.exchange(exchangeForm(forged))
		if status == http.StatusOK {
			t.Fatal("forged token accepted")
		}
	})

	t.Run("alg none", func(t *testing.T) {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"` + h.github.KID + `"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + h.github.Issuer + `","aud":"` + h.cfg.Audience + `","sub":"x","jti":"n1","exp":9999999999}`))
		status, _ := h.exchange(exchangeForm(header + "." + payload + "."))
		if status == http.StatusOK {
			t.Fatal("alg none accepted")
		}
	})

	t.Run("hmac confusion", func(t *testing.T) {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"` + h.github.KID + `"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + h.github.Issuer + `","aud":"` + h.cfg.Audience + `","sub":"repo:example/payments:environment:production","repository":"example/payments","environment":"production","jti":"h1","exp":9999999999}`))
		mac := hmac.New(sha256.New, []byte("public-key-bytes"))
		_, _ = mac.Write([]byte(header + "." + payload))
		sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		status, _ := h.exchange(exchangeForm(header + "." + payload + "." + sig))
		if status == http.StatusOK {
			t.Fatal("hmac token accepted")
		}
	})

	t.Run("replay", func(t *testing.T) {
		tok := h.githubToken(nil)
		status, _ := h.exchange(exchangeForm(tok))
		if status != http.StatusOK {
			t.Fatal("first use failed")
		}
		status, out := h.exchange(exchangeForm(tok))
		if status == http.StatusOK {
			t.Fatalf("replay accepted: %v", out)
		}
	})

	t.Run("scope escalation", func(t *testing.T) {
		form := exchangeForm(h.githubToken(nil))
		form.Set("scope", "orders:write")
		status, out := h.exchange(form)
		if status == http.StatusOK {
			t.Fatalf("scope escalation accepted: %v", out)
		}
	})

	t.Run("unknown scope", func(t *testing.T) {
		form := exchangeForm(h.githubToken(nil))
		form.Set("scope", "orders:admin")
		status, out := h.exchange(form)
		if status == http.StatusOK {
			t.Fatalf("unknown scope accepted: %v", out)
		}
		if out["error"] != "invalid_scope" {
			t.Fatalf("error %v", out["error"])
		}
	})

	t.Run("policy deny", func(t *testing.T) {
		tok := h.githubToken(jwt.MapClaims{
			"sub":        "repo:example/other:environment:production",
			"repository": "example/other",
		})
		status, out := h.exchange(exchangeForm(tok))
		if status == http.StatusOK {
			t.Fatalf("policy deny accepted: %v", out)
		}
		if out["error"] != "access_denied" {
			t.Fatalf("error %v", out["error"])
		}
	})

	t.Run("jku rejected", func(t *testing.T) {
		raw, err := h.github.SignWithHeader(map[string]any{
			"alg": "ES256", "kid": h.github.KID, "jku": "https://evil.example/jwks",
		}, jwt.MapClaims{
			"iss": h.github.Issuer, "aud": h.cfg.Audience, "sub": "repo:example/payments:environment:production",
			"repository": "example/payments", "environment": "production",
			"jti": "jku-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		status, _ := h.exchange(exchangeForm(raw))
		if status == http.StatusOK {
			t.Fatal("jku token accepted")
		}
	})

	t.Run("missing iat", func(t *testing.T) {
		raw, err := h.github.SignWithHeader(map[string]any{
			"alg": "ES256", "kid": h.github.KID, "typ": "JWT",
		}, jwt.MapClaims{
			"iss": h.github.Issuer, "aud": h.cfg.Audience, "sub": "repo:example/payments:environment:production",
			"repository": "example/payments", "environment": "production",
			"jti": "no-iat-1", "exp": time.Now().Add(time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		status, out := h.exchange(exchangeForm(raw))
		if status == http.StatusOK {
			t.Fatalf("token without iat accepted: %v", out)
		}
	})
}

func TestDelegationAndChainDepth(t *testing.T) {
	h := newHarness(t)
	actor, err := h.spiffe.Mint(jwt.MapClaims{
		"iss": h.spiffe.Issuer,
		"aud": h.cfg.Audience,
		"sub": "spiffe://example.org/ns/edge/sa/gateway",
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	form := exchangeForm(h.githubToken(nil))
	form.Set("actor_token", actor)
	form.Set("actor_token_type", tokenTypeJWT)
	status, out := h.exchange(form)
	if status != http.StatusOK {
		t.Fatalf("delegation failed: %d %v", status, out)
	}
	raw, _ := out["access_token"].(string)
	parsed, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	act, _ := claims["act"].(map[string]any)
	if act["sub"] != "spiffe://example.org/ns/edge/sa/gateway" {
		t.Fatalf("act %#v", act)
	}

	deepActor, err := h.spiffe.Mint(jwt.MapClaims{
		"iss": h.spiffe.Issuer,
		"aud": h.cfg.Audience,
		"sub": "spiffe://example.org/ns/edge/sa/gateway",
		"act": map[string]any{
			"sub": "hop-1",
			"act": map[string]any{"sub": "hop-2"},
		},
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	form = exchangeForm(h.githubToken(nil))
	form.Set("actor_token", deepActor)
	form.Set("actor_token_type", tokenTypeJWT)
	status, out = h.exchange(form)
	if status == http.StatusOK {
		t.Fatalf("deep chain accepted: %v", out)
	}
}

func TestAdminRotateRequiresToken(t *testing.T) {
	h := newHarness(t)
	admin := httptest.NewServer(h.srv.AdminHandler())
	t.Cleanup(admin.Close)
	resp, err := http.Post(admin.URL+"/admin/v1/keys/rotate", "application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, admin.URL+"/admin/v1/keys/rotate", nil)
	req.Header.Set("Authorization", "Bearer admin-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate status %d", resp.StatusCode)
	}
}
