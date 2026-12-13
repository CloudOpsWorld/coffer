package cli

import (
	"slices"
	"strings"
	"testing"
)

func TestItemLockSetChangeRemove(t *testing.T) {
	h := newHarnessOpt(t, cheapLocks)
	h.initUnlocked()
	h.stdin = "pw-LOCKME\n"
	h.mustRun("add", "web", "--type", "login", "--stdin", "--field", "username=bob")

	// Set: a new lock password, twice, then the no-escrow confirmation.
	h.prompts = nil
	h.secrets = []string{lockPassA, lockPassA}
	h.lines = []string{iUnderstand}
	h.mustRun("item-lock", "web", "--fields", "password")
	if !strings.Contains(h.errb.String(), "Use a password different from the vault passphrase.") || len(h.prompts) != 3 {
		t.Fatalf("set: prompts %q, stderr %q", h.prompts, h.errb.String())
	}
	m := h.show("web")
	if !m.Locked || mustField(t, m, "password").Level != "locked" || mustField(t, m, "username").Level != "plain" {
		t.Fatalf("after set: %+v", m)
	}
	h.secrets = []string{lockPassA}
	h.mustRun("get", "web")
	if h.out.String() != "pw-LOCKME" {
		t.Fatalf("get after set = %q", h.out.String())
	}

	// Change: the current password, then the new one twice and the
	// confirmation.
	h.prompts = nil
	h.secrets = []string{lockPassA, lockPassB, lockPassB}
	h.lines = []string{iUnderstand}
	h.mustRun("item-lock", "web", "--change")
	if len(h.prompts) != 4 || h.prompts[0] != "Lock password for web: " {
		t.Fatalf("change prompts %q", h.prompts)
	}
	h.secrets = []string{lockPassA}
	if code := h.run("get", "web"); code != ExitDenied {
		t.Fatalf("old lock password after change: exit %d", code)
	}
	h.mustRun("lock") // reset the backoff
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	h.secrets = []string{lockPassB}
	h.mustRun("get", "web")
	if h.out.String() != "pw-LOCKME" {
		t.Fatalf("get after change = %q", h.out.String())
	}

	// Remove: the lock password; the fields become secret.
	h.prompts = nil
	h.secrets = []string{lockPassB}
	h.mustRun("item-lock", "web", "--remove")
	m = h.show("web")
	if m.Locked || mustField(t, m, "password").Level != "secret" {
		t.Fatalf("after remove: %+v", m)
	}
	h.prompts = nil
	h.mustRun("get", "web")
	if h.out.String() != "pw-LOCKME" || len(h.prompts) != 0 {
		t.Fatalf("get after remove = %q, prompts %q", h.out.String(), h.prompts)
	}

	// --level f=locked on an item without a lock asks for a new lock.
	h.secrets = []string{lockPassA, lockPassA}
	h.lines = []string{iUnderstand}
	h.mustRun("edit", "web", "--level", "password=locked")
	if m := h.show("web"); !m.Locked || mustField(t, m, "password").Level != "locked" {
		t.Fatalf("edit --level locked: %+v", m)
	}
	// An edit touching the lock asks the current lock password; one that
	// does not touch it asks nothing.
	h.prompts = nil
	h.mustRun("edit", "web", "--field", "username=carol")
	if len(h.prompts) != 0 {
		t.Fatalf("an edit of a plain field asked %q", h.prompts)
	}
	h.secrets = []string{lockPassA}
	h.mustRun("edit", "web", "--level", "password=secret")
	if len(h.prompts) != 1 || h.prompts[0] != "Lock password for web: " {
		t.Fatalf("lowering a locked field asked %q", h.prompts)
	}
	if m := h.show("web"); m.Locked {
		t.Fatalf("lock kept: %+v", m)
	}

	// --change / --remove of an item without a lock, and conflicting flags.
	if code := h.run("item-lock", "web", "--change", "--remove"); code != ExitUsage {
		t.Fatalf("--change --remove: exit %d", code)
	}
	actions := []string{}
	for _, ev := range auditEvents(t, h) {
		if ev.Kind == "item-lock" && ev.Decision == "" { // the applied change (not entry A)
			actions = append(actions, ev.Action)
		}
	}
	for _, want := range []string{"lock-set", "lock-change", "lock-remove"} {
		if !slices.Contains(actions, want) {
			t.Fatalf("item-lock actions recorded %v, want %s", actions, want)
		}
	}
}
