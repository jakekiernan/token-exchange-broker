// Package replay remembers subject and actor token identifiers until expiry.
package replay

import (
	"fmt"
	"sync"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/clock"
)

const defaultMaxEntries = 100_000

// Cache remembers subject and actor token jti values until expiry.
type Cache struct {
	mu         sync.Mutex
	clock      clock.Clock
	maxEntries int
	seen       map[string]time.Time
}

// New returns an empty replay cache.
func New(clk clock.Clock, maxEntries int) *Cache {
	if clk == nil {
		clk = clock.Real{}
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &Cache{clock: clk, maxEntries: maxEntries, seen: map[string]time.Time{}}
}

// Consume records issuer+jti until exp. A second use is an error.
func (c *Cache) Consume(issuer, jti string, exp time.Time) error {
	if issuer == "" || jti == "" {
		return fmt.Errorf("issuer and jti are required")
	}
	key := issuer + "\x00" + jti
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeLocked(now)
	if until, ok := c.seen[key]; ok && now.Before(until) {
		return fmt.Errorf("token replay")
	}
	if len(c.seen) >= c.maxEntries {
		return fmt.Errorf("replay cache full")
	}
	c.seen[key] = exp
	return nil
}

func (c *Cache) purgeLocked(now time.Time) {
	for k, exp := range c.seen {
		if !now.Before(exp) {
			delete(c.seen, k)
		}
	}
}

// Len returns the number of unexpired entries. Test helper.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purgeLocked(c.clock.Now())
	return len(c.seen)
}
