package jwks

import (
	"net/http/httptest"
	"testing"

	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/fakeissuer"
)

func TestResolveAndDiscovery(t *testing.T) {
	iss, err := fakeissuer.New("https://issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(iss.Handler())
	t.Cleanup(srv.Close)
	iss.Issuer = srv.URL
	f := New(srv.Client())
	trusted := &config.TrustedIssuer{
		Issuer: srv.URL, DiscoveryURL: srv.URL + "/.well-known/openid-configuration",
		Algorithms: []string{"ES256"},
	}
	key, err := f.Resolve(t.Context(), trusted, iss.KID)
	if err != nil {
		t.Fatal(err)
	}
	if key.Alg != "ES256" {
		t.Fatalf("alg %s", key.Alg)
	}
	if _, err := f.Resolve(t.Context(), trusted, "missing"); err == nil {
		t.Fatal("unknown kid accepted")
	}
}
