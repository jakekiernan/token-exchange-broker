// Command demo runs an offline token-exchange walkthrough on synthetic data.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-exchange-broker/internal/broker"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/fakeissuer"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
	"github.com/jakekiernan/token-exchange-broker/internal/policy"
	"github.com/jakekiernan/token-exchange-broker/pkg/exchange"
	"github.com/jakekiernan/token-mint/pkg/verify"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "txb-demo-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	github, err := fakeissuer.New("http://127.0.0.1:18083")
	if err != nil {
		return err
	}
	k8s, err := fakeissuer.New("http://127.0.0.1:18084")
	if err != nil {
		return err
	}
	spiffe, err := fakeissuer.New("http://127.0.0.1:18085")
	if err != nil {
		return err
	}
	mint, err := fakeissuer.New("http://127.0.0.1:18086")
	if err != nil {
		return err
	}

	ghLn, err := listen("127.0.0.1:18083")
	if err != nil {
		return err
	}
	k8sLn, err := listen("127.0.0.1:18084")
	if err != nil {
		return err
	}
	spLn, err := listen("127.0.0.1:18085")
	if err != nil {
		return err
	}
	mintLn, err := listen("127.0.0.1:18086")
	if err != nil {
		return err
	}
	brokerLn, err := listen("127.0.0.1:18082")
	if err != nil {
		return err
	}
	apiLn, err := listen("127.0.0.1:18087")
	if err != nil {
		return err
	}

	go serve(ghLn, github.Handler())
	go serve(k8sLn, k8s.Handler())
	go serve(spLn, spiffe.Handler())
	go serve(mintLn, mint.Handler())

	cfg := demoConfig(tmp, filepath.Join(root, "policies/demo.cedar"))
	if err := cfg.Validate(); err != nil {
		return err
	}
	km, err := keys.NewManager(filepath.Join(tmp, "keys"), cfg.SigningAlg, clock.Real{}, cfg.AccessTokenTTL.Duration()+cfg.ClockSkew.Duration())
	if err != nil {
		return err
	}
	engine, err := policy.Load(cfg.PolicyFile)
	if err != nil {
		return err
	}
	srv, err := broker.New(broker.Options{Config: cfg, Keys: km, JWKS: jwks.New(nil), Policy: engine})
	if err != nil {
		return err
	}
	go serve(brokerLn, srv.Handler())

	verifier, err := verify.New(verify.Config{
		Issuer:      cfg.Issuer,
		Audience:    "api://orders",
		JWKSURL:     cfg.Issuer + "/jwks",
		AllowedAlgs: []string{"ES256"},
	})
	if err != nil {
		return err
	}
	api := http.NewServeMux()
	api.Handle("GET /v1/orders", verifier.RequireScopes("orders:read")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := verify.ClaimsFromContext(r.Context())
		sub := ""
		if claims != nil {
			sub = claims.Subject
		}
		writeJSON(w, http.StatusOK, map[string]any{"orders": []string{"synthetic-order-1"}, "sub": sub})
	})))
	go serve(apiLn, api)

	if err := waitHTTP(cfg.Issuer + "/healthz"); err != nil {
		return err
	}

	client := &exchange.Client{TokenURL: cfg.Issuer + "/token"}
	ctx := context.Background()

	fmt.Println("== metadata ==")
	if err := printGET(cfg.Issuer + "/.well-known/oauth-authorization-server"); err != nil {
		return err
	}

	fmt.Println("== github impersonation allow ==")
	ghTok, err := github.Mint(jwt.MapClaims{
		"aud":         cfg.Audience,
		"sub":         "repo:example/payments:environment:production",
		"repository":  "example/payments",
		"environment": "production",
		"ref":         "refs/heads/main",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	ex, err := client.Exchange(ctx, exchange.Request{SubjectToken: ghTok, Audience: "api://orders", Scope: "orders:read"})
	if err != nil {
		return fmt.Errorf("github exchange: %w", err)
	}
	fmt.Printf("issued scope=%s expires_in=%d\n", ex.Scope, ex.ExpiresIn)
	if err := callAPI("http://127.0.0.1:18087/v1/orders", ex.AccessToken, http.StatusOK); err != nil {
		return err
	}

	fmt.Println("== kubernetes impersonation allow ==")
	k8sTok, err := k8s.Mint(jwt.MapClaims{
		"aud": cfg.Audience,
		"sub": "system:serviceaccount:payments:api",
		"kubernetes.io": map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]any{"name": "api"},
		},
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	if _, err := client.Exchange(ctx, exchange.Request{SubjectToken: k8sTok, Audience: "api://orders"}); err != nil {
		return fmt.Errorf("k8s exchange: %w", err)
	}
	fmt.Println("k8s exchange allowed")

	fmt.Println("== spiffe impersonation allow ==")
	spTok, err := spiffe.Mint(jwt.MapClaims{
		"aud": cfg.Audience,
		"sub": "spiffe://example.org/ns/payments/sa/api",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	if _, err := client.Exchange(ctx, exchange.Request{SubjectToken: spTok, Audience: "api://orders"}); err != nil {
		return fmt.Errorf("spiffe exchange: %w", err)
	}
	fmt.Println("spiffe exchange allowed")

	fmt.Println("== token-mint subject token allow ==")
	mintTok, err := mint.MintAccess(jwt.MapClaims{
		"aud":       "api://orders",
		"sub":       "orders-reader",
		"client_id": "orders-reader",
		"scope":     "orders:read",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	if _, err := client.Exchange(ctx, exchange.Request{
		SubjectToken:     mintTok,
		SubjectTokenType: "urn:ietf:params:oauth:token-type:access_token",
		Audience:         "api://orders",
		Scope:            "orders:read",
	}); err != nil {
		return fmt.Errorf("token-mint exchange: %w", err)
	}
	fmt.Println("token-mint exchange allowed")

	fmt.Println("== delegation allow ==")
	ghTok2, err := github.Mint(jwt.MapClaims{
		"aud":         cfg.Audience,
		"sub":         "repo:example/payments:environment:production",
		"repository":  "example/payments",
		"environment": "production",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	actorTok, err := spiffe.Mint(jwt.MapClaims{
		"aud": cfg.Audience,
		"sub": "spiffe://example.org/ns/edge/sa/gateway",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	del, err := client.Exchange(ctx, exchange.Request{
		SubjectToken: ghTok2,
		ActorToken:   actorTok,
		Audience:     "api://orders",
		Scope:        "orders:read",
	})
	if err != nil {
		return fmt.Errorf("delegation: %w", err)
	}
	if err := printAct(del.AccessToken); err != nil {
		return err
	}

	fmt.Println("== negative: replay ==")
	_, err = client.Exchange(ctx, exchange.Request{SubjectToken: ghTok, Audience: "api://orders", Scope: "orders:read"})
	if err == nil {
		return fmt.Errorf("replay should fail")
	}
	fmt.Println(err)

	fmt.Println("== negative: scope escalation ==")
	ghTok3, err := github.Mint(jwt.MapClaims{
		"aud":         cfg.Audience,
		"sub":         "repo:example/payments:environment:production",
		"repository":  "example/payments",
		"environment": "production",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	_, err = client.Exchange(ctx, exchange.Request{SubjectToken: ghTok3, Audience: "api://orders", Scope: "orders:write"})
	if err == nil {
		return fmt.Errorf("scope escalation should fail")
	}
	fmt.Println(err)

	fmt.Println("== negative: policy deny (wrong repo) ==")
	badRepo, err := github.Mint(jwt.MapClaims{
		"aud":         cfg.Audience,
		"sub":         "repo:example/other:environment:production",
		"repository":  "example/other",
		"environment": "production",
	}, 2*time.Minute)
	if err != nil {
		return err
	}
	_, err = client.Exchange(ctx, exchange.Request{SubjectToken: badRepo, Audience: "api://orders", Scope: "orders:read"})
	if err == nil {
		return fmt.Errorf("wrong repo should fail")
	}
	fmt.Println(err)

	fmt.Println("== negative: expired subject token ==")
	expired, err := github.Mint(jwt.MapClaims{
		"aud":         cfg.Audience,
		"sub":         "repo:example/payments:environment:production",
		"repository":  "example/payments",
		"environment": "production",
		"exp":         time.Now().Add(-2 * time.Minute).Unix(),
		"iat":         time.Now().Add(-3 * time.Minute).Unix(),
	}, time.Minute)
	if err != nil {
		return err
	}
	_, err = client.Exchange(ctx, exchange.Request{SubjectToken: expired, Audience: "api://orders"})
	if err == nil {
		return fmt.Errorf("expired token should fail")
	}
	fmt.Println(err)

	fmt.Println("demo ok")
	return nil
}

func demoConfig(tmp, policyFile string) *config.Config {
	return &config.Config{
		Listen:         "127.0.0.1:18082",
		AdminListen:    "127.0.0.1:19092",
		Issuer:         "http://127.0.0.1:18082",
		Audience:       "https://token-exchange.example/broker",
		DataDir:        tmp,
		SigningAlg:     config.AlgES256,
		AccessTokenTTL: config.Duration(5 * time.Minute),
		ClockSkew:      config.Duration(60 * time.Second),
		MaxActDepth:    3,
		PolicyFile:     policyFile,
		ClientID:       "token-exchange-broker",
		TrustedIssuers: []config.TrustedIssuer{
			{ID: "github-actions", Kind: config.KindGitHub, Issuer: "http://127.0.0.1:18083", DiscoveryURL: "http://127.0.0.1:18083/.well-known/openid-configuration", Audience: "https://token-exchange.example/broker", Algorithms: []string{"ES256"}},
			{ID: "kubernetes", Kind: config.KindKubernetes, Issuer: "http://127.0.0.1:18084", JWKSURL: "http://127.0.0.1:18084/jwks", Audience: "https://token-exchange.example/broker", Algorithms: []string{"ES256"}},
			{ID: "spiffe", Kind: config.KindSPIFFE, Issuer: "http://127.0.0.1:18085", JWKSURL: "http://127.0.0.1:18085/jwks", Audience: "https://token-exchange.example/broker", Algorithms: []string{"ES256"}},
			{ID: "token-mint", Kind: config.KindTokenMint, Issuer: "http://127.0.0.1:18086", JWKSURL: "http://127.0.0.1:18086/jwks", Audience: "api://orders", Algorithms: []string{"ES256"}, RequireTyp: "at+jwt"},
		},
		Audiences: []config.Audience{
			{Name: "api://orders", Scopes: []string{"orders:read", "orders:write"}, DefaultScopes: []string{"orders:read"}},
		},
	}
}

func listen(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

func serve(ln net.Listener, h http.Handler) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	_ = srv.Serve(ln)
}

func waitHTTP(url string) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url) //nolint:gosec,noctx // demo loopback health check
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", url)
}

func printGET(url string) error {
	resp, err := http.Get(url) //nolint:gosec,noctx
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	fmt.Println(string(body))
	return nil
}

func callAPI(url, token string, want int) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("api status=%d body=%s\n", resp.StatusCode, string(body))
	if resp.StatusCode != want {
		return fmt.Errorf("api status %d", resp.StatusCode)
	}
	return nil
}

func printAct(raw string) error {
	tok, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return err
	}
	claims := tok.Claims.(jwt.MapClaims)
	b, _ := json.Marshal(claims["act"])
	fmt.Printf("delegation act=%s sub=%v\n", string(b), claims["sub"])
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
