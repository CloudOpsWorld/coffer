package agent

import (
	"errors"
	"testing"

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
