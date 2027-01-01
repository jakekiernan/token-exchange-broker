// Package policy evaluates Cedar rules for token exchange.
package policy

import (
	"fmt"
	"os"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/jakekiernan/token-exchange-broker/internal/identity"
)

const (
	// ActionImpersonate is the Cedar action when actor_token is absent.
	ActionImpersonate = "impersonate"
	// ActionDelegate is the Cedar action when actor_token is present.
	ActionDelegate = "delegate"
)

// Request is one Cedar authorization request.
type Request struct {
	Action     string
	Audience   string
	Scopes     []string
	Subject    identity.Workload
	Actor      *identity.Workload
	ChainDepth int
}

// Decision is the Cedar outcome. Error is set when evaluation itself failed.
type Decision struct {
	Allowed bool
	Reasons []string
	Error   string
}

// Engine holds a parsed Cedar policy set.
type Engine struct {
	policies *cedar.PolicySet
}

// Load reads a Cedar policy file.
func Load(path string) (*Engine, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ps, err := cedar.NewPolicySetFromBytes(path, raw)
	if err != nil {
		return nil, fmt.Errorf("parse cedar policies: %w", err)
	}
	return &Engine{policies: ps}, nil
}

// Evaluate allows only when Cedar permits and reports no evaluation errors.
// Cedar skip-on-error would otherwise drop a broken policy and could allow.
func (e *Engine) Evaluate(req Request) Decision {
	principal := workloadEntity(req.Subject)
	entities := cedar.EntityMap{
		principal.UID: principal,
		cedar.NewEntityUID("Audience", cedar.String(req.Audience)): {
			UID:        cedar.NewEntityUID("Audience", cedar.String(req.Audience)),
			Parents:    cedar.NewEntityUIDSet(),
			Attributes: cedar.NewRecord(cedar.RecordMap{}),
		},
		cedar.NewEntityUID("Action", cedar.String(req.Action)): {
			UID:        cedar.NewEntityUID("Action", cedar.String(req.Action)),
			Parents:    cedar.NewEntityUIDSet(),
			Attributes: cedar.NewRecord(cedar.RecordMap{}),
		},
	}
	ctx := cedar.RecordMap{
		"scopes":      scopeSet(req.Scopes),
		"chain_depth": cedar.Long(req.ChainDepth),
		"audience":    cedar.String(req.Audience),
	}
	if req.Actor != nil {
		actor := workloadEntity(*req.Actor)
		entities[actor.UID] = actor
		ctx["actor"] = actor.UID
		ctx["actor_issuer_id"] = cedar.String(req.Actor.IssuerID)
		ctx["actor_subject"] = cedar.String(req.Actor.Subject)
	}

	cedarReq := cedar.Request{
		Principal: principal.UID,
		Action:    cedar.NewEntityUID("Action", cedar.String(req.Action)),
		Resource:  cedar.NewEntityUID("Audience", cedar.String(req.Audience)),
		Context:   cedar.NewRecord(ctx),
	}
	decision, diag := cedar.Authorize(e.policies, entities, cedarReq)
	if len(diag.Errors) > 0 {
		return Decision{Allowed: false, Error: "policy evaluation error"}
	}
	out := Decision{Allowed: decision == cedar.Allow}
	for _, r := range diag.Reasons {
		out.Reasons = append(out.Reasons, string(r.PolicyID))
	}
	return out
}

func workloadEntity(w identity.Workload) cedar.Entity {
	id := w.IssuerID + "|" + w.Subject
	attrs := cedar.RecordMap{
		"issuer_id":        cedar.String(w.IssuerID),
		"issuer":           cedar.String(w.Issuer),
		"kind":             cedar.String(w.Kind),
		"subject":          cedar.String(w.Subject),
		"repository":       cedar.String(w.Repository),
		"environment":      cedar.String(w.Environment),
		"ref":              cedar.String(w.Ref),
		"job_workflow_ref": cedar.String(w.JobWorkflowRef),
		"namespace":        cedar.String(w.Namespace),
		"serviceaccount":   cedar.String(w.ServiceAccount),
		"spiffe_id":        cedar.String(w.SPIFFEID),
		"client_id":        cedar.String(w.ClientID),
		"scope":            cedar.String(w.Scope),
	}
	uid := cedar.NewEntityUID("Workload", cedar.String(id))
	return cedar.Entity{
		UID:        uid,
		Parents:    cedar.NewEntityUIDSet(),
		Attributes: cedar.NewRecord(attrs),
	}
}

func scopeSet(scopes []string) cedar.Set {
	vals := make([]cedar.Value, 0, len(scopes))
	for _, s := range scopes {
		vals = append(vals, cedar.String(s))
	}
	return cedar.NewSet(vals...)
}
