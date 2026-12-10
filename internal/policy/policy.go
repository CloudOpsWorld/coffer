// Package policy decides whether a secret use needs a presence prompt or is
// covered by a per-(item, executable) grace window.
package policy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"coffer/internal/hw"
	"coffer/internal/vault"
)

// Requester identifies the process asking to use an item.
type Requester struct {
	PID   int
	Exe   string
	Chain []string // display only
}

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
}

// New returns a Gate using p for prompts and now as its clock.
func New(p hw.Presence, now func() time.Time) *Gate {
	return &Gate{p: p, now: now, grants: map[graceKey]time.Time{}}
}

// Reset drops all grace grants (call on lock).
func (g *Gate) Reset() {
	g.mu.Lock()
	g.grants = map[graceKey]time.Time{}
	g.mu.Unlock()
}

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

	req := r.Exe
	if len(r.Chain) > 0 {
		req += " (" + strings.Join(r.Chain, " → ") + ")"
	}
	reason := "reveal secret"
	if it.Type == vault.TypeSSHKey {
		reason = "use ssh key"
	}
	if err := g.p.Confirm(ctx, hw.Prompt{Item: it.Name, Requester: req, Reason: reason}); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("policy: %w: %v", hw.ErrUnavailable, ctx.Err())
		}
		return "", err
	}
	if win > 0 {
		g.mu.Lock()
		if exp := g.now().Add(win); exp.After(g.grants[key]) {
			g.grants[key] = exp
		}
		g.mu.Unlock()
	}
	return "presence", nil
}
