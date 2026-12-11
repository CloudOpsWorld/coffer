// Package policy decides whether a secret use needs a presence prompt or is
// covered by a per-(item, executable) grace window.
package policy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"coffer/internal/hw"
	"coffer/internal/vault"
)

// Requester identifies the process asking to use an item.
type Requester struct {
	PID   int
	Exe   string
	Chain []string // display only
}

// ErrLocked is returned when the gate was reset while a prompt was in flight.
var ErrLocked = fmt.Errorf("policy: locked during prompt: %w", hw.ErrUnavailable)

// ErrRevoked is returned when the item was revoked while a prompt was in flight.
var ErrRevoked = fmt.Errorf("policy: item revoked during prompt: %w", hw.ErrUnavailable)

type graceKey struct{ item, exe string }

// Gate enforces per-item presence policy. Safe for concurrent use.
//
// The mutex is never held across Presence.Confirm. Consequently two
// concurrent requests for the same (item, exe) may both prompt; each
// approval records a grant (the later expiry wins).
type Gate struct {
	p      hw.Presence
	now    func() time.Time
	mu     sync.Mutex
	grants map[graceKey]time.Time // expiry
	gen    uint64
	revGen map[string]uint64 // per-item revoke generation
}

// New returns a Gate using p for prompts and now as its clock.
func New(p hw.Presence, now func() time.Time) *Gate {
	return &Gate{p: p, now: now, grants: map[graceKey]time.Time{}, revGen: map[string]uint64{}}
}

// Reset drops all grace grants (call on lock).
func (g *Gate) Reset() {
	g.mu.Lock()
	g.grants = map[graceKey]time.Time{}
	g.gen++
	g.revGen = map[string]uint64{}
	g.mu.Unlock()
}

// Revoke removes all grants for an item (call on edit/delete).
func (g *Gate) Revoke(itemID string) {
	g.mu.Lock()
	g.revGen[itemID]++
	for k := range g.grants {
		if k.item == itemID {
			delete(g.grants, k)
		}
	}
	g.mu.Unlock()
}

// Clean makes s safe to show in a presence prompt: control and format
// (unicode.Cf, e.g. bidi overrides) characters become '?', and the result is
// capped at 256 runes.
func Clean(s string) string {
	r := []rune(s)
	for i, c := range r {
		if c == ' ' {
			continue
		}
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || !unicode.IsGraphic(c) || unicode.IsSpace(c) {
			r[i] = '?'
		}
	}
	if len(r) > 256 {
		r = r[:256]
	}
	return string(r)
}

func clean(s string) string { return Clean(s) }

func graceWindow(it vault.Item) time.Duration {
	if it.Type != vault.TypeSSHKey || it.Policy.Mode != vault.PolicyGrace || it.Policy.GraceMinutes <= 0 {
		return 0
	}
	return time.Duration(it.Policy.GraceMinutes) * time.Minute
}

// Authorize returns "grace" if a live grace window covers the use, or
// "presence" after the user approves a prompt. Denied or failed prompts
// record nothing.
func (g *Gate) Authorize(ctx context.Context, it vault.Item, r Requester) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("policy: %w: %v", hw.ErrUnavailable, err)
	}
	win := graceWindow(it)
	key := graceKey{it.ID, r.Exe}
	g.mu.Lock()
	gen, rev := g.gen, g.revGen[it.ID]
	g.mu.Unlock()
	if win > 0 {
		g.mu.Lock()
		exp, ok := g.grants[key]
		if ok && !g.now().Before(exp) {
			delete(g.grants, key)
			ok = false
		}
		g.mu.Unlock()
		if ok {
			return "grace", nil
		}
	}

	req := clean(r.Exe)
	chain := make([]string, len(r.Chain))
	for i, c := range r.Chain {
		chain[i] = clean(c)
	}
	if len(chain) > 0 {
		req += " (" + strings.Join(chain, " → ") + ")"
	}
	reason := "reveal secret"
	if it.Type == vault.TypeSSHKey {
		reason = "use ssh key"
	}
	if err := g.p.Confirm(ctx, hw.Prompt{Item: clean(it.Name), Requester: req, Reason: reason}); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("policy: %w: %v", hw.ErrUnavailable, ctx.Err())
		}
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.gen != gen {
		return "", ErrLocked
	}
	if g.revGen[it.ID] != rev {
		return "", ErrRevoked
	}
	if win > 0 {
		if exp := g.now().Add(win); exp.After(g.grants[key]) {
			g.grants[key] = exp
		}
	}
	return "presence", nil
}
