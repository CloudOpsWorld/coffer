package transfer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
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

// aliasHW is a hardware backend whose handles carry a variant byte before
// the key id: two different handles can name one key (like Windows Hello
// handles with another padding byte or ciphertext). KeyID names the key.
type aliasHW struct {
	mu      sync.Mutex
	live    map[string]bool
	deleted []string
	secrets [][]byte // every slice Secret returned (A-08)
}

func newAliasHW() *aliasHW { return &aliasHW{live: map[string]bool{}} }

func (a *aliasHW) Name() string          { return "alias-hardware" }
func (a *aliasHW) Strength() hw.Strength { return hw.StrengthHardware }
func (a *aliasHW) Enroll([]byte) ([]byte, error) {
	h := make([]byte, 17)
	h[0] = 1
	if _, err := rand.Read(h[1:]); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.live[string(h[1:])] = true
	a.mu.Unlock()
	return h, nil
}
func (a *aliasHW) KeyID(h []byte) (string, error) {
	if len(h) != 17 || h[0] == 0 {
		return "", errors.New("alias: bad handle")
	}
	return hex.EncodeToString(h[1:]), nil
}
func (a *aliasHW) Secret(h []byte, _ hw.Prompt) ([]byte, error) {
	id, err := a.KeyID(h)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.live[string(h[1:])] {
		return nil, errors.New("alias: deleted")
	}
	s := sha256.Sum256([]byte("alias" + id))
	out := s[:]
	a.secrets = append(a.secrets, out)
	return out, nil
}
func (a *aliasHW) Delete(h []byte) error {
	if _, err := a.KeyID(h); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.live, string(h[1:]))
	a.deleted = append(a.deleted, hex.EncodeToString(h[1:]))
	return nil
}

// A-02 (security review): the guard compares key identities (KeyID), not
// handle bytes; it fails closed when a handle cannot be identified or the
// vault file cannot be read.
func TestPlantedAliasHandleCannotDeleteVaultKey(t *testing.T) {
	m := newMachine(t)
	m.use()
	be := newAliasHW()
	hw.Register(be.Name(), func(string) (hw.Backend, error) { return be, nil })
	v, rk, err := vault.Create(m.vaultPath(), oldPass, be, m.ctr)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	v.Close()
	handle := deviceHandle(t, m.vaultPath())
	alias := bytes.Clone(handle)
	alias[0] = 2 // another encoding of the same key
	short := handle[:5]
	plant := func(h []byte) {
		kf, _ := json.Marshal(map[string]any{"backend": be.Name(), "handle": h, "fingerprint": "AAAAAAAA", "expires": 1})
		if err := os.WriteFile(filepath.Join(m.dir, pendingKeyName), kf, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(m.dir, pendingName), []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, h := range map[string][]byte{"alias": alias, "unparsable": short} {
		plant(h)
		if err := ClearPendingWith(be); err == nil {
			t.Fatalf("%s: ClearPending reported no refusal", name)
		}
		if len(be.deleted) != 0 {
			t.Fatalf("%s: deleted %q", name, be.deleted)
		}
	}
	// A vault file that cannot be inspected: refuse too (fail closed).
	vb := mustReadFile(t, m.vaultPath())
	if err := os.WriteFile(m.vaultPath(), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := make([]byte, 17)
	other[0] = 1
	plant(other)
	if err := ClearPendingWith(be); err == nil || len(be.deleted) != 0 {
		t.Fatalf("unreadable vault: err %v, deleted %q", err, be.deleted)
	}
	if err := os.WriteFile(m.vaultPath(), vb, 0o600); err != nil {
		t.Fatal(err)
	}
	// A real, different request key is still deleted.
	plant(other)
	if err := ClearPendingWith(be); err != nil || len(be.deleted) != 1 {
		t.Fatalf("other key: err %v, deleted %q", err, be.deleted)
	}
	w, err := vault.Open(m.vaultPath(), oldPass, be, m.ctr)
	if err != nil {
		t.Fatalf("vault no longer opens: %v", err)
	}
	w.Close()
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A-08: loading a hardware-sealed request wipes the seed key the backend
// returned (the deferred wipe once captured only the key file's bytes).
func TestLoadRequestWipesHardwareSeedKey(t *testing.T) {
	m := newMachine(t)
	m.use()
	be := newAliasHW()
	req, err := NewRequestWith(be)
	if err != nil {
		t.Fatal(err)
	}
	req.Wipe()
	be.secrets = nil
	r, err := LoadRequestWith(be)
	if err != nil {
		t.Fatal(err)
	}
	r.Wipe()
	if len(be.secrets) != 1 {
		t.Fatalf("%d Secret calls, want 1", len(be.secrets))
	}
	if !bytes.Equal(be.secrets[0], make([]byte, len(be.secrets[0]))) {
		t.Fatal("the hardware seed key was not wiped")
	}
}

// A-12: removing a pending file that is a symlink removes the link and
// never writes through it.
func TestShredDoesNotFollowSymlink(t *testing.T) {
	d := t.TempDir()
	p, victim := filepath.Join(d, "pending-enroll"), filepath.Join(d, "victim")
	if err := os.WriteFile(victim, []byte("precious data!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, p); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if err := shredFile(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious data!" {
		t.Fatalf("symlink target was changed: %q", b)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("link not removed: %v", err)
	}
}

// V-AB-03: a hard link planted at the pending-file path (to the vault
// file, or any file of the user's on the same volume) is never written
// through: the link count is above one, so only the entry is removed.
func TestShredDoesNotWriteThroughHardLink(t *testing.T) {
	d := t.TempDir()
	p, victim := filepath.Join(d, "pending-enroll"), filepath.Join(d, "vault.coffer")
	if err := os.WriteFile(victim, []byte("precious data!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, p); err != nil {
		t.Skipf("cannot create a hard link here: %v", err)
	}
	if err := shredFile(p); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "precious data!" {
		t.Fatalf("hard-link target was changed: %q %v", b, err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("link not removed: %v", err)
	}
}

// shredFile zero-fills and removes a regular file.
func TestShredRegularFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pending-enroll")
	if err := os.WriteFile(p, []byte("seed seed seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shredFile(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("file not removed: %v", err)
	}
	if err := shredFile(p); !os.IsNotExist(err) {
		t.Fatalf("shred of a missing file = %v, want not-exist", err)
	}
}

// A-02 hardening (F-A/F-C handoff): with a backend that tells request keys
// apart (hw.RequestKeyDeleter), a planted pending-enroll.key naming any
// other vault key of the user, not only this data directory's, deletes
// nothing.
func TestPlantedHandleOfAnotherVaultKeyNotDeleted(t *testing.T) {
	m := newMachine(t)
	m.use()
	fake := m.be
	hw.Register(fake.Name(), func(string) (hw.Backend, error) { return fake, nil })
	v := oldVault(t, m)
	v.Close()
	// A vault key of another vault (another data directory).
	otherKey, err := fake.Enroll(bytes.Repeat([]byte{0x77}, 16))
	if err != nil {
		t.Fatal(err)
	}
	kf, _ := json.Marshal(map[string]any{"backend": fake.Name(), "handle": otherKey, "fingerprint": "AAAAAAAA", "expires": 1})
	if err := os.WriteFile(filepath.Join(m.dir, pendingKeyName), kf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.dir, pendingName), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ClearPendingWith(fake); !errors.Is(err, hw.ErrNotRequestKey) {
		t.Fatalf("ClearPendingWith = %v, want ErrNotRequestKey", err)
	}
	if n := countCalls(fake.Calls(), "Delete"); n != 0 {
		t.Fatalf("%d Delete calls", n)
	}
	if _, err := fake.Secret(otherKey, hw.Prompt{}); err != nil {
		t.Fatalf("the other vault's key was deleted: %v", err)
	}
	for _, f := range []string{pendingName, pendingKeyName} {
		if _, err := os.Lstat(filepath.Join(m.dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s kept: %v", f, err)
		}
	}
}

// The request key is enrolled for hw.PendingEnrollKeyID (the value
// transfer used before it moved to hw).
func TestPendingKeyIDIsHw(t *testing.T) {
	h := sha256.Sum256([]byte("coffer pending-enroll key v1"))
	if !bytes.Equal(hw.PendingEnrollKeyID(), h[:16]) {
		t.Fatal("hw.PendingEnrollKeyID changed: pending requests of older builds would not open")
	}
}
