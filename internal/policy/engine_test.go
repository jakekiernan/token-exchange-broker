package policy

import (
	"path/filepath"
	"testing"

	"github.com/jakekiernan/token-exchange-broker/internal/identity"
)

func TestDemoPolicyAllowAndDeny(t *testing.T) {
	eng, err := Load(filepath.Join("..", "..", "policies", "demo.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	github := identity.Workload{
		IssuerID: "github-actions", Kind: "github",
		Subject:    "repo:example/payments:environment:production",
		Repository: "example/payments", Environment: "production",
	}
	allow := eng.Evaluate(Request{
		Action: ActionImpersonate, Audience: "api://orders",
		Scopes: []string{"orders:read"}, Subject: github,
	})
	if !allow.Allowed {
		t.Fatalf("%+v", allow)
	}
	denyScope := eng.Evaluate(Request{
		Action: ActionImpersonate, Audience: "api://orders",
		Scopes: []string{"orders:write"}, Subject: github,
	})
	if denyScope.Allowed {
		t.Fatal("orders:write allowed")
	}
	denyRepo := eng.Evaluate(Request{
		Action: ActionImpersonate, Audience: "api://orders",
		Scopes:  []string{"orders:read"},
		Subject: identity.Workload{IssuerID: "github-actions", Repository: "example/other", Environment: "production"},
	})
	if denyRepo.Allowed {
		t.Fatal("wrong repo allowed")
	}
}

func TestDelegationPolicy(t *testing.T) {
	eng, err := Load(filepath.Join("..", "..", "policies", "demo.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	actor := identity.Workload{IssuerID: "spiffe", Subject: "spiffe://example.org/ns/edge/sa/gateway", SPIFFEID: "spiffe://example.org/ns/edge/sa/gateway"}
	dec := eng.Evaluate(Request{
		Action: ActionDelegate, Audience: "api://orders", Scopes: []string{"orders:read"},
		Subject: identity.Workload{IssuerID: "github-actions", Repository: "example/payments", Environment: "production"},
		Actor:   &actor, ChainDepth: 1,
	})
	if !dec.Allowed {
		t.Fatalf("%+v", dec)
	}
}
