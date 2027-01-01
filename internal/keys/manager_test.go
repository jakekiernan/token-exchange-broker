package keys

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
)

func TestRotateKeepsRetiredKey(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old := m.Active().KID
	if err := m.Rotate(); err != nil {
		t.Fatal(err)
	}
	if m.Active().KID == old {
		t.Fatal("kid unchanged")
	}
	if m.Lookup(old) == nil {
		t.Fatal("retired key missing")
	}
	raw, err := m.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty jwks")
	}
}

func TestRefuseWorldReadableKey(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, config.AlgES256, clock.Real{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, m.Active().KID+".pem")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dir, config.AlgES256, clock.Real{}, time.Hour); err == nil {
		t.Fatal("loaded world-readable key")
	}
}
