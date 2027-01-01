package identity

import (
	"testing"

	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/jwtin"
)

func TestKubernetesClaims(t *testing.T) {
	tok := &jwtin.Token{
		Kind:    config.KindKubernetes,
		Subject: "system:serviceaccount:payments:api",
		Claims: map[string]any{
			"kubernetes.io": map[string]any{
				"namespace":      "payments",
				"serviceaccount": map[string]any{"name": "api"},
			},
		},
	}
	w := FromToken(tok)
	if w.Namespace != "payments" || w.ServiceAccount != "api" {
		t.Fatalf("%+v", w)
	}
}

func TestKubernetesSubjectFallback(t *testing.T) {
	tok := &jwtin.Token{
		Kind:    config.KindKubernetes,
		Subject: "system:serviceaccount:payments:worker",
		Claims:  map[string]any{},
	}
	w := FromToken(tok)
	if w.Namespace != "payments" || w.ServiceAccount != "worker" {
		t.Fatalf("%+v", w)
	}
}
