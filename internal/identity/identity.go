// Package identity extracts policy attributes from verified tokens.
package identity

import (
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/jwtin"
)

// Workload is the policy-facing identity extracted from a verified token.
type Workload struct {
	IssuerID       string
	Issuer         string
	Kind           string
	Subject        string
	Repository     string
	Environment    string
	Ref            string
	JobWorkflowRef string
	Namespace      string
	ServiceAccount string
	SPIFFEID       string
	ClientID       string
	Scope          string
}

// FromToken extracts issuer-specific claims after verification.
func FromToken(tok *jwtin.Token) Workload {
	w := Workload{
		IssuerID: tok.IssuerID,
		Issuer:   tok.Issuer,
		Kind:     tok.Kind,
		Subject:  tok.Subject,
	}
	switch tok.Kind {
	case config.KindGitHub:
		w.Repository = stringClaim(tok.Claims, "repository")
		w.Environment = stringClaim(tok.Claims, "environment")
		w.Ref = stringClaim(tok.Claims, "ref")
		w.JobWorkflowRef = stringClaim(tok.Claims, "job_workflow_ref")
	case config.KindKubernetes:
		w.Namespace, w.ServiceAccount = kubernetesNames(tok)
	case config.KindSPIFFE:
		w.SPIFFEID = tok.Subject
	case config.KindTokenMint, "broker":
		w.ClientID = stringClaim(tok.Claims, "client_id")
		w.Scope = stringClaim(tok.Claims, "scope")
	}
	return w
}

func kubernetesNames(tok *jwtin.Token) (namespace, sa string) {
	if nested, ok := tok.Claims["kubernetes.io"].(map[string]any); ok {
		namespace = stringClaim(nested, "namespace")
		if saObj, ok := nested["serviceaccount"].(map[string]any); ok {
			sa = stringClaim(saObj, "name")
		}
	}
	if namespace == "" {
		namespace = stringClaim(tok.Claims, "namespace")
	}
	if sa == "" {
		sa = stringClaim(tok.Claims, "serviceaccount")
	}
	if sa == "" {
		parts := splitSA(tok.Subject)
		if parts[0] != "" {
			namespace, sa = parts[0], parts[1]
		}
	}
	return namespace, sa
}

func splitSA(sub string) [2]string {
	const prefix = "system:serviceaccount:"
	if len(sub) <= len(prefix) || sub[:len(prefix)] != prefix {
		return [2]string{}
	}
	rest := sub[len(prefix):]
	for i := 0; i < len(rest); i++ {
		if rest[i] == ':' {
			return [2]string{rest[:i], rest[i+1:]}
		}
	}
	return [2]string{}
}

func stringClaim(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}
