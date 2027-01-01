package issue

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
)

func TestMintAndCapTTL(t *testing.T) {
	km, err := keys.NewManager(t.TempDir(), config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	raw, jti, ttl, err := Mint(km.Active(), Params{
		Issuer: "https://broker.example", Subject: "sub", Audience: "api://orders",
		ClientID: "token-exchange-broker", Scope: "orders:read",
		TTL: 5 * time.Minute, Now: now, SubjectExp: now.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if raw == "" || jti == "" {
		t.Fatal("empty token")
	}
	if ttl > 30*time.Second {
		t.Fatalf("ttl %s", ttl)
	}
}
