// Package audit writes token-exchange decision logs without raw tokens.
package audit

import (
	"log/slog"
)

// Event is a token-exchange decision record. It never includes raw tokens.
type Event struct {
	Decision   string
	Reason     string
	Error      string
	IssuerID   string
	Subject    string
	ActorID    string
	Actor      string
	Audience   string
	Scope      string
	Action     string
	ChainDepth int
	IssuedJTI  string
	Policies   []string
}

// Logger writes structured audit events.
type Logger struct {
	log *slog.Logger
}

// New returns an audit logger.
func New(log *slog.Logger) *Logger {
	if log == nil {
		log = slog.Default()
	}
	return &Logger{log: log}
}

// Record writes one decision event.
func (l *Logger) Record(ev Event) {
	attrs := []any{
		"decision", ev.Decision,
		"reason", ev.Reason,
		"issuer_id", ev.IssuerID,
		"subject", ev.Subject,
		"audience", ev.Audience,
		"scope", ev.Scope,
		"action", ev.Action,
		"chain_depth", ev.ChainDepth,
	}
	if ev.Error != "" {
		attrs = append(attrs, "error", ev.Error)
	}
	if ev.Actor != "" {
		attrs = append(attrs, "actor_issuer_id", ev.ActorID, "actor", ev.Actor)
	}
	if ev.IssuedJTI != "" {
		attrs = append(attrs, "issued_jti", ev.IssuedJTI)
	}
	if len(ev.Policies) > 0 {
		attrs = append(attrs, "policies", ev.Policies)
	}
	l.log.Info("token_exchange", attrs...)
}
