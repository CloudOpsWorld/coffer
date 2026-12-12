package transfer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/vault"
)

func deviceHandle(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return fi.DeviceHandle
}

func countCalls(calls []string, want string) int {
	n := 0
	for _, c := range calls {
		if c == want {
			n++
		}
	}
	return n
}

// A-02: a planted, unauthenticated pending-enroll.key naming the vault's
// own device handle must not make coffer delete the vault's device key.
func TestPlantedPendingKeyCannotDeleteVaultKey(t *testing.T) {
	m := newMachine(t)
	m.use()
	hw.Register(m.be.Name(), func(string) (hw.Backend, error) { return m.be, nil })
	v := oldVault(t, m)
	v.Close()
	handle := deviceHandle(t, m.vaultPath())
	if len(handle) == 0 {
		t.Fatal("no device handle")
	}
	plant := func(backend string) {
		kf, _ := json.Marshal(map[string]any{"backend": backend, "handle": handle, "fingerprint": "AAAAAAAA", "expires": 1})
		if err := os.WriteFile(filepath.Join(m.dir, pendingKeyName), kf, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(m.dir, pendingName), []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []struct {
		name string
		do   func() error
	}{
		{"PendingStatus", func() error { _, _, err := PendingStatus(); return err }},
		{"ClearPending", ClearPending},
		{"ClearPendingWith", func() error { return ClearPendingWith(m.be) }},
	} {
		plant(m.be.Name())
		_ = op.do()
		if n := countCalls(m.be.Calls(), "Delete"); n != 0 {
			t.Fatalf("%s: %d Delete calls on the vault's backend", op.name, n)
		}
		if _, err := os.Lstat(filepath.Join(m.dir, pendingKeyName)); !os.IsNotExist(err) {
			t.Fatalf("%s: the planted key file was kept: %v", op.name, err)
		}
	}
	w, err := vault.Open(m.vaultPath(), oldPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("vault no longer opens: %v", err)
	}
	w.Close()
}

// A-02: the backend name in pending-enroll.key is bounded like a device
// slot's before it reaches hw.Lookup.
func TestPendingKeyBackendNameValidated(t *testing.T) {
	kf, _ := json.Marshal(map[string]any{"backend": "Fake\nHardware", "handle": []byte("h"), "expires": 1})
	if _, ok := parseHWKey(kf); ok {
		t.Fatal("parseHWKey accepted an invalid backend name")
	}
}

// A-12: overwrite zero-fills only the file it was given: a file swapped in
// after the Lstat (a rename here; a symlink in the attack) is left alone.
func TestOverwriteRefusesSwappedFile(t *testing.T) {
	d := t.TempDir()
	p, other := filepath.Join(d, "pending-enroll"), filepath.Join(d, "victim")
	if err := os.WriteFile(p, []byte("seed seed seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := lstatPinned(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("precious data!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, p); err != nil {
		t.Fatal(err)
	}
	if err := overwrite(p, fi); err == nil {
		t.Fatal("overwrite of a swapped file succeeded")
	}
	if b, _ := os.ReadFile(p); string(b) != "precious data!" {
		t.Fatalf("swapped-in file was changed: %q", b)
	}
}
