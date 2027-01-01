package audit

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRecordOmitsNothingSensitiveByConstruction(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	New(log).Record(Event{
		Decision: "allow", Reason: "issued", IssuerID: "github-actions",
		Subject:  "repo:example/payments:environment:production",
		Audience: "api://orders", Scope: "orders:read", Action: "impersonate",
		IssuedJTI: "abc",
	})
	out := buf.String()
	if !strings.Contains(out, "token_exchange") {
		t.Fatalf("missing event: %s", out)
	}
	if strings.Contains(out, "eyJ") {
		t.Fatal("raw token-like value logged")
	}
}
