package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/policy"
)

// FR-8 (ledger T5): a copy of an ssh-key's private key is an export: it is
// prompted as "EXPORT private key" every time, a live signing grant never
// covers it, and it is audited as a copy of the private-key field.
func TestCopyPrivateKeyIsExport(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 1440}, testKey("PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	// The control client is this test binary: give it a live sign grant.
	r := policy.Requester{PID: os.Getpid(), Exe: selfExe(t)}
	if err := e.srv.UseSSHKey(context.Background(), m.ID, "SHA256:x", r, localBind, func([]byte) (string, error) { return "", nil }); err != nil {
		t.Fatal(err)
	}
	base, mark := len(p.all()), len(e.events(t))
	for i := 0; i < 2; i++ {
		v, _, err := c.CopyField("deploy", "private-key", nil)
		if err != nil || string(v) != string(testKey("PRIVATE KEY")) {
			t.Fatalf("copy: %q %v", v, err)
		}
	}
	ps := p.all()[base:]
	if len(ps) != 2 {
		t.Fatalf("private-key copies prompted %d times, want 2 (never graced)", len(ps))
	}
	for _, pr := range ps {
		if !strings.HasPrefix(pr.Reason, "EXPORT private key") {
			t.Fatalf("copy prompt reason %q", pr.Reason)
		}
	}
	evs := entries(e.events(t)[mark:], audit.KindReveal, "private-key")
	if len(evs) != 2 {
		t.Fatalf("entries: %+v", evs)
	}
	for _, ev := range evs {
		if ev.Action != audit.ActionCopy || ev.Decision != "allow" || ev.Method != "presence" {
			t.Fatalf("copy entry: %+v", ev)
		}
	}
}

// FR-8 (ledger T6 M5): item-lock change and remove of an item in backoff
// are refused before the prompt and before any derivation (the
// backoff-skip class), on record with the backoff decision.
func TestLockChangeRemoveInBackoffBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	le.lockedItem(t)
	le.noRefusalLimit()
	if _, _, err := le.c.RevealField("safe", "pin", wrongPW); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	n, d, mark := p.count(), le.h.count(), len(le.events(t))
	if err := le.c.ItemLockChange("safe", lockPW, lockPW2); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("change in backoff: %v", err)
	}
	if err := le.c.ItemLockRemove("safe", lockPW); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("remove in backoff: %v", err)
	}
	if p.count() != n || le.h.count() != d {
		t.Fatalf("prompts %d, derivations %d in backoff", p.count()-n, le.h.count()-d)
	}
	evs := le.since(t, mark)
	if len(evs) != 2 {
		t.Fatalf("entries: %+v", evs)
	}
	for _, e := range evs {
		if e.Kind != audit.KindDenied || e.Decision != "lock-backoff" {
			t.Fatalf("entry: %+v", e)
		}
	}
	le.h.advance(time.Hour) // past the backoff: the change goes through
	if err := le.c.ItemLockChange("safe", lockPW, lockPW2); err != nil {
		t.Fatalf("change after the backoff: %v", err)
	}
}
