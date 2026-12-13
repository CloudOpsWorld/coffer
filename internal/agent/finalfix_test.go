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

// FR-5 (ledger T6 M3): a lock password longer than any can be is a bad
// request before anything else, on every path: no prompt, no derivation,
// no lock-failed entry, no backoff.
func TestOversizedLockPasswordBadRequest(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	le.noRefusalLimit()
	big := make([]byte, vault.MaxLockPassword+1)
	for i := range big {
		big[i] = 'a'
	}
	n, d, mark := p.count(), le.h.count(), len(le.events(t))
	calls := map[string]func() error{
		"reveal": func() error { _, _, err := le.c.RevealField("safe", "pin", big); return err },
		"copy":   func() error { _, _, err := le.c.CopyField("safe", "pin", big); return err },
		"put": func() error {
			_, err := le.c.Put(PutArgs{ID: m.ID, Name: "safe"}, map[string][]byte{"pin": lockVal2}, big, nil)
			return err
		},
		"change": func() error { return le.c.ItemLockChange("safe", big, lockPW2) },
		"remove": func() error { return le.c.ItemLockRemove("safe", big) },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v, want bad request", name, err)
		}
	}
	if p.count() != n || le.h.count() != d {
		t.Fatalf("prompts %d, derivations %d", p.count()-n, le.h.count()-d)
	}
	for _, e := range le.since(t, mark) {
		if e.Action == audit.ActionLockFailed {
			t.Fatalf("counted as a failed lock password: %+v", e)
		}
	}
	// No backoff started: the right password works at once.
	if v, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil || string(v) != string(lockVal) {
		t.Fatalf("right password after: %q %v", v, err)
	}
}
