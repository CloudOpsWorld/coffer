package agent

import (
	"errors"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/vault"
)

func (p *switchPresence) last() hw.Prompt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.prompts[len(p.prompts)-1]
}

// FR-3 (ruling): deleting an item with an item lock needs presence only
// (a forgotten lock password must not make an item undeletable), and the
// prompt says the item has an item lock.
func TestDeleteLockedItemPromptSaysLocked(t *testing.T) {
	p := &switchPresence{}
	le := newLockEnv(t, p)
	le.lockedItem(t)
	if err := le.c.Delete("safe"); err != nil {
		t.Fatalf("delete of a locked item without the lock password: %v", err)
	}
	pr := p.last()
	if pr.Reason != "DELETE custom item with item lock" || len(pr.Reason) > hw.PromptReasonMax {
		t.Fatalf("prompt reason %q", pr.Reason)
	}
	if _, err := le.c.Get("safe"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("still there: %v", err)
	}
	if err := le.c.Delete("github"); err != nil {
		t.Fatal(err)
	}
	if pr := p.last(); pr.Reason != "delete "+string(vault.TypeLogin)+" item" {
		t.Fatalf("plain delete reason %q", pr.Reason)
	}
	// The longest type name still fits the OS prompt's reason.
	if r := "DELETE " + string(vault.TypeSoftwareLicence) + " item with item lock"; len(r) > hw.PromptReasonMax {
		t.Fatalf("reason %q is cut by the OS prompt", r)
	}
}

// noRefusalLimit turns the refusal rate limit off for le's server.
func (le *lockEnv) noRefusalLimit() {
	now := time.Now()
	le.srv.mu.Lock()
	le.srv.refusalClock = func() time.Time { now = now.Add(time.Hour); return now }
	le.srv.mu.Unlock()
}

// FR-4 (ledger T6 M2): a missing lock password is recorded with one
// decision on every path: releases, puts and item-lock ops.
func TestLockPasswordRequiredOneDecision(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	le.noRefusalLimit()
	mark := len(le.events(t))
	if _, _, err := le.c.RevealField("safe", "pin", nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("reveal: %v", err)
	}
	if _, err := le.c.Put(PutArgs{ID: m.ID, Name: "safe"}, map[string][]byte{"pin": lockVal2}, nil, nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("put: %v", err)
	}
	if err := le.c.ItemLockChange("safe", nil, lockPW2); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("lock change: %v", err)
	}
	if err := le.c.ItemLockRemove("safe", nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("lock remove: %v", err)
	}
	evs := le.since(t, mark)
	if len(evs) != 4 {
		t.Fatalf("entries: %+v", evs)
	}
	for _, e := range evs {
		if e.Kind != audit.KindDenied || e.Decision != decisionLockPasswordRequired {
			t.Fatalf("entry %s/%s decision %q, want %q", e.Kind, e.Action, e.Decision, decisionLockPasswordRequired)
		}
	}
}
