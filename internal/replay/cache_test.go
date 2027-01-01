package replay

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/clock"
)

func TestConsumeRejectsReplay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := New(clock.Fixed{T: now}, 10)
	exp := now.Add(time.Minute)
	if err := c.Consume("iss", "jti-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := c.Consume("iss", "jti-1", exp); err == nil {
		t.Fatal("expected replay error")
	}
	if err := c.Consume("other", "jti-1", exp); err != nil {
		t.Fatal(err)
	}
}

func TestConsumeExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clk := &mutableClock{t: now}
	c := New(clk, 10)
	if err := c.Consume("iss", "jti-1", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	clk.t = now.Add(2 * time.Second)
	if err := c.Consume("iss", "jti-1", clk.t.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

type mutableClock struct{ t time.Time }

func (m *mutableClock) Now() time.Time { return m.t }
