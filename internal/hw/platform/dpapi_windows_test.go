//go:build windows

package platform

// Final-review C1 end to end on the real DPAPI counter (CryptProtectData
// with CRYPTPROTECT_UI_FORBIDDEN: no prompt, no TPM; see winhw's counter
// tests) wrapped as Select wraps it, with a passphrase-only device slot.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/hw/winhw"
	"coffer/internal/vault"
)

func TestUnreadableDPAPICounterRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	sel := choose(dir, probe{
		counter:     func() (hw.Counter, error) { return winhw.NewCounter(dir) },
		counterKind: "dpapi",
	})
	pass := []byte("correct horse battery staple")
	be := soft.NewNone()
	v, rk, err := vault.Create(path, pass, be, sel.Counter)
	if err != nil {
		t.Fatal(err)
	}
	defer rk.Wipe()
	if kind := hw.CounterKind(sel.Counter); !strings.HasPrefix(kind, "dpapi:") {
		t.Fatalf("new vault's counter kind %q, want dpapi:<id>", kind)
	}
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	oldCopy, _ := os.ReadFile(path)

	// Junk in counter2.dpapi (as an unusable DPAPI master key, or any
	// same-user process, would leave it).
	ctrFile := filepath.Join(dir, "counter2.dpapi")
	if err := os.WriteFile(ctrFile, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = vault.Open(path, pass, be, sel.Counter)
	if !errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "coffer restore --force") {
		t.Fatalf("open with counter2.dpapi unreadable: %v, want ErrHardwareGone with the restore guidance", err)
	}
	r, err := vault.RestoreForce(snap.Data, rk, path, pass, be, sel.Counter)
	if err != nil {
		t.Fatalf("restore --force with the recovery key: %v", err)
	}
	aside := r.CounterReplaced()
	r.Close()
	if b, err := os.ReadFile(aside); err != nil || string(b) != "junk" {
		t.Fatalf("the unreadable counter was not kept at %q: %q, %v", aside, b, err)
	}
	w, err := vault.Open(path, pass, be, sel.Counter)
	if err != nil {
		t.Fatalf("open the restored vault: %v", err)
	}
	w.Close()
	// The copy guarded by the old store is refused, although its counter
	// (2) matches the new store's.
	if err := os.WriteFile(path, oldCopy, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Open(path, pass, be, sel.Counter); !errors.Is(err, vault.ErrRollback) ||
		!errors.Is(err, hw.ErrCounterReplaced) {
		t.Fatalf("old copy after the restore: %v, want a rollback refusal", err)
	}
}
