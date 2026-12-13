// Package policy decides whether a secret use needs a presence prompt or is
// covered by a per-(item, executable, action) grace window.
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

// ErrLocked is returned when the gate was reset while a prompt was in flight.
var ErrLocked = fmt.Errorf("policy: locked during prompt: %w", hw.ErrUnavailable)

// ErrRevoked is returned when the item was revoked while a prompt was in flight.
var ErrRevoked = fmt.Errorf("policy: item revoked during prompt: %w", hw.ErrUnavailable)

// Actions a use is authorised for (audit B-01, pinned interface P4). A
// grace grant is keyed on (item, exe, action, destination): a grant made
// for one action never covers another, and one made for one destination
// (SSH: the bound host key, V-AB-01) never covers another. Only ActionSign is ever graceable, so an SSH
// signing grant can never release the private key (ActionExport).
const (
	ActionSign   = "sign"   // one SSH signature with an ssh-key item
	ActionReveal = "reveal" // a secret field's value leaves the agent
	ActionCopy   = "copy"   // a secret field's value leaves the agent for the clipboard
	ActionUse    = "use"    // reserved: the secret is used inside the agent
	ActionExport = "export" // the private key of an ssh-key item leaves the agent
)

// Use describes one authorisation request.
type Use struct {
	// Action is one of the Action constants.
	Action string
	// Graceable: the caller allows a grace window for this use. Grace still
	// applies only to ActionSign on an ssh-key item with policy grace; the
	// SSH agent sets it only for a connection whose every session-bind is
	// valid and not forwarded (P5). An approval of a use that is not
	// graceable records no grant.
	Graceable bool
	// Destination is where the use goes: for ActionSign the SHA256
	// fingerprint of the connection's bound destination host key. It is
	// part of the grant key (V-AB-01): a grant earned for one host never
	// covers a use for another. A graceable use without a Destination gets
	// no grace (fail closed).
	Destination string
	// Reason (optional) replaces the default prompt reason for Action. Keep
	// it short and fixed: it is cut at hw.PromptReasonMax.
	Reason string
	// Detail (optional) is shown in the prompt's item text before the
	// item name (the item text is what is cut when the prompt is too
	// long, from its end, so what matters most goes first).
	Detail string
	// Snap (optional) is the gate state taken together with the read of
	// the item (Gate.Snapshot): a revoke or reset after it voids the use.
	// Zero means "take it now".
	Snap Snapshot
	// Locked: the use releases a locked field (spec §5). It is never
	// graced: no grant covers it and its approval records none, whatever
	// Graceable says. Its prompt reason starts with "LOCKED ".
	Locked bool
}

// Snapshot records the gate's lock generation and an item's revoke
// generation at one moment (see Gate.Snapshot).
type Snapshot struct {
	gen, rev uint64
	ok       bool
}

type graceKey struct{ item, exe, action, dest string }

// Gate enforces per-item presence policy. Safe for concurrent use.
//
// The mutex is never held across Presence.Confirm. Consequently two
// concurrent requests for the same (item, exe, action, destination) may
// both prompt; each approval records a grant (the later expiry wins).
type Gate struct {
	p      hw.Presence
	now    func() time.Time
	mu     sync.Mutex
	grants map[graceKey]time.Time // expiry
	gen    uint64
	revGen map[string]uint64 // per-item revoke generation
}

// New returns a Gate using p for prompts and now as its clock. The clock
// should be a wall clock (time.Now().Round(0)): a monotonic clock stops
// during suspend on Linux and macOS, which would stretch grace windows by
// the time asleep (B-14).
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

// Snapshot returns the current lock and revoke generations for itemID.
// Take it under the same lock as the read of the item (the agent's s.mu,
// which also covers its Revoke and Reset calls), and pass it in Use.Snap:
// an edit landing between that read and Authorize then voids the use
// (B-07) instead of letting a grant for the old version be recorded.
func (g *Gate) Snapshot(itemID string) Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Snapshot{gen: g.gen, rev: g.revGen[itemID], ok: true}
}

// Clean makes s safe to show in a presence prompt: control and format
// (unicode.Cf, e.g. bidi overrides) characters become '?', and the result is
// capped at 256 runes. (Implemented by hw.CleanText, so the vault package,
// which policy imports, applies the same cleaning.)
func Clean(s string) string { return hw.CleanText(s) }

func clean(s string) string { return Clean(s) }

// graceWindow is the grace window a use may get: only an SSH signature
// (ActionSign) the caller marked graceable and gave a Destination, with an
// ssh-key item whose policy is grace; never a locked use.
func graceWindow(it vault.Item, u Use) time.Duration {
	if u.Locked || u.Action != ActionSign || !u.Graceable || u.Destination == "" {
		return 0
	}
	if it.Type != vault.TypeSSHKey || it.Policy.Mode != vault.PolicyGrace || it.Policy.GraceMinutes <= 0 {
		return 0
	}
	return time.Duration(it.Policy.GraceMinutes) * time.Minute
}

// reasonFor is the default prompt reason of an action.
// lockedPrefix starts the prompt reason of a locked use.
const lockedPrefix = "LOCKED "

func reasonFor(it vault.Item, action string) string {
	switch action {
	case ActionSign:
		return "use ssh key"
	case ActionExport:
		return "EXPORT private key"
	case ActionCopy:
		return "copy field"
	}
	if it.Type == vault.TypeSSHKey {
		return "EXPORT private key" // never let a reveal of a key read like a signature
	}
	return "reveal field"
}

func (g *Gate) valid(s Snapshot, itemID string) error {
	if g.gen != s.gen {
		return ErrLocked
	}
	if g.revGen[itemID] != s.rev {
		return ErrRevoked
	}
	return nil
}

// Authorize returns "grace" if a live grace window covers the use, or
// "presence" after the user approves a prompt. Denied or failed prompts
// record nothing.
func (g *Gate) Authorize(ctx context.Context, it vault.Item, r Requester, u Use) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("policy: %w: %v", hw.ErrUnavailable, err)
	}
	if u.Action == "" {
		return "", fmt.Errorf("policy: no action given")
	}
	win := graceWindow(it, u)
	key := graceKey{it.ID, r.Exe, u.Action, u.Destination}
	g.mu.Lock()
	snap := u.Snap
	if !snap.ok {
		snap = Snapshot{gen: g.gen, rev: g.revGen[it.ID], ok: true}
	}
	if err := g.valid(snap, it.ID); err != nil {
		g.mu.Unlock()
		return "", err
	}
	if win > 0 {
		exp, ok := g.grants[key]
		if ok && !g.now().Before(exp) {
			delete(g.grants, key)
			ok = false
		}
		if ok {
			g.mu.Unlock()
			return "grace", nil
		}
	}
	g.mu.Unlock()

	// The exe's and parents' base names always stay visible (the path is
	// requester-chosen); see hw.RequesterText.
	req := hw.RequesterText(r.Exe, r.Chain, hw.PromptRequesterMax)
	reason := u.Reason
	if reason == "" {
		reason = reasonFor(it, u.Action)
	}
	if u.Locked && !strings.HasPrefix(reason, lockedPrefix) {
		reason = lockedPrefix + reason
	}
	item := it.Name
	if u.Detail != "" {
		item = u.Detail + " " + it.Name
	}
	if err := g.p.Confirm(ctx, hw.SanitizePrompt(hw.Prompt{Item: item, Requester: req, Reason: reason}, clean)); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("policy: %w: %v", hw.ErrUnavailable, ctx.Err())
		}
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.valid(snap, it.ID); err != nil {
		return "", err
	}
	if win > 0 {
		if exp := g.now().Add(win); exp.After(g.grants[key]) {
			g.grants[key] = exp
		}
	}
	return "presence", nil
}
