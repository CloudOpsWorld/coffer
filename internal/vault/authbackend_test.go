package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"coffer/internal/crypto/sym"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// authDouble is an hw.AuthBackend test double: each handle's object has an
// authValue fixed at EnrollAuth; SecretAuth with another auth fails with
// hw.ErrAuthFail, like a TPM sealed object (TPM_RC_AUTH_FAIL).
type authDouble struct {
	mu     sync.Mutex
	master []byte
	objs   map[string][]byte // handle -> authValue
	calls  []string
	auths  [][]byte // every auth received (copies)
}

func newAuthDouble() *authDouble {
	m := make([]byte, 32)
	rand.Read(m)
	return &authDouble{master: m, objs: map[string][]byte{}}
}

func (d *authDouble) Name() string          { return "auth-double" }
func (d *authDouble) Strength() hw.Strength { return hw.StrengthHardware }

func (d *authDouble) rec(s string) {
	d.mu.Lock()
	d.calls = append(d.calls, s)
	d.mu.Unlock()
}

func (d *authDouble) Enroll([]byte) ([]byte, error) {
	d.rec("Enroll")
	return nil, errors.New("authDouble: Enroll must not be called")
}

func (d *authDouble) Secret([]byte, hw.Prompt) ([]byte, error) {
	d.rec("Secret")
	return nil, errors.New("authDouble: Secret must not be called")
}

func (d *authDouble) EnrollAuth(vaultID, auth []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "EnrollAuth")
	d.auths = append(d.auths, bytes.Clone(auth))
	h := make([]byte, 16)
	rand.Read(h)
	d.objs[string(h)] = bytes.Clone(auth)
	return h, nil
}

func (d *authDouble) SecretAuth(handle, auth []byte, p hw.Prompt) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "SecretAuth")
	d.auths = append(d.auths, bytes.Clone(auth))
	want, ok := d.objs[string(handle)]
	if !ok {
		return nil, hw.ErrHardwareGone
	}
	if !bytes.Equal(want, auth) {
		return nil, hw.ErrAuthFail
	}
	return sym.Derive(d.master, "auth double", handle), nil
}

func (d *authDouble) Delete(handle []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "Delete")
	delete(d.objs, string(handle))
	return nil
}

func (d *authDouble) live(handle []byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.objs[string(handle)]
	return ok
}

func (d *authDouble) snapshot() (calls []string, auths [][]byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...), append([][]byte(nil), d.auths...)
}

// renamed gives a FakeHardware another backend name.
type renamed struct {
	*soft.FakeHardware
	name string
}

func (r renamed) Name() string { return r.name }

func TestOpenUsesSlotBackend(t *testing.T) {
	fh := soft.NewFakeHardware()
	hw.Register("fake-hardware", func(string) (hw.Backend, error) { return fh, nil })
	e := newEnv(t, fh)
	v, _ := e.create(t)
	if err := v.Put(Item{Name: "x", Type: TypePassword, Secret: []byte("s")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	// The caller's default backend is "none"; the slot says fake-hardware.
	w, err := Open(e.path, pass, soft.NewNone(), e.ctr)
	if err != nil {
		t.Fatalf("Open with the default backend: %v", err)
	}
	defer w.Close()
	if !strings.Contains(w.Protection(), "fake-hardware") || w.Weak() {
		t.Fatalf("protection %q weak %v", w.Protection(), w.Weak())
	}
	// Key management uses the slot's backend, not the caller's.
	if err := w.ChangePassphrase([]byte("new passphrase here")); err != nil {
		t.Fatalf("ChangePassphrase after registry open: %v", err)
	}

	// A slot whose backend is not registered is refused, naming it.
	e2 := newEnv(t, renamed{soft.NewFakeHardware(), "unregistered-backend-xyz"})
	v2, _ := e2.create(t)
	v2.Close()
	_, err = Open(e2.path, pass, soft.NewNone(), e2.ctr)
	if !errors.Is(err, hw.ErrUnknownBackend) || !strings.Contains(err.Error(), "unregistered-backend-xyz") {
		t.Fatalf("unregistered backend: %v", err)
	}
}

func TestAuthBackendUsed(t *testing.T) {
	d := newAuthDouble()
	e := newEnv(t, d)
	v, _ := e.create(t)
	kdf := v.hdr.KDF
	v.Close()

	w := e.open(t, pass)
	w.Close()
	calls, auths := d.snapshot()
	for _, c := range calls {
		if c == "Secret" || c == "Enroll" {
			t.Fatalf("plain %s called on an AuthBackend: %v", c, calls)
		}
	}
	if len(auths) < 2 {
		t.Fatalf("calls %v", calls)
	}
	passKey := sym.Passphrase(pass, sym.KDFParams{Memory: kdf.Memory, Time: kdf.Time, Threads: kdf.Threads, Salt: kdf.Salt})
	want := sym.Derive(passKey, "coffer tpm auth v1")
	for i, a := range auths {
		if !bytes.Equal(a, want) {
			t.Fatalf("auth %d is not HKDF(Argon2id(pass), \"coffer tpm auth v1\")", i)
		}
		if bytes.Equal(a, passKey) {
			t.Fatal("auth is the raw Argon2id output")
		}
	}

	if _, err := Open(e.path, []byte("wrong passphrase"), d, e.ctr); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v, want ErrWrongPassphrase", err)
	}
}

func TestChangePassphraseReenrollsAuthBackend(t *testing.T) {
	d := newAuthDouble()
	e := newEnv(t, d)
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	oldHandle := bytes.Clone(v.hdr.deviceSlot().Handle)
	newPass := []byte("a brand new passphrase")
	if err := v.ChangePassphrase(newPass); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}
	newHandle := bytes.Clone(v.hdr.deviceSlot().Handle)
	if bytes.Equal(oldHandle, newHandle) {
		t.Fatal("device object was not re-enrolled under the new auth")
	}
	if !d.live(oldHandle) || !d.live(newHandle) {
		t.Fatal("old handle deleted before the new one was saved")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if d.live(oldHandle) {
		t.Fatal("old handle not deleted after the new one was saved")
	}
	if !d.live(newHandle) {
		t.Fatal("new handle deleted")
	}
	v.Close()
	if _, err := Open(e.path, pass, d, e.ctr); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase: %v", err)
	}
	e.open(t, newPass)

	// A change that is never saved leaves the old object alone and deletes
	// the new one on Close.
	w := e.open(t, newPass)
	cur := bytes.Clone(w.hdr.deviceSlot().Handle)
	if err := w.ChangePassphrase([]byte("never saved passphrase")); err != nil {
		t.Fatal(err)
	}
	unsaved := bytes.Clone(w.hdr.deviceSlot().Handle)
	w.Close()
	if !d.live(cur) || d.live(unsaved) {
		t.Fatalf("after unsaved change: current live %v, unsaved live %v", d.live(cur), d.live(unsaved))
	}
}

// longHandle returns an Enroll that yields a handle over 4 KiB.
type longHandle struct{ *soft.FakeHardware }

func (l longHandle) Enroll(id []byte) ([]byte, error) {
	if _, err := l.FakeHardware.Enroll(id); err != nil {
		return nil, err
	}
	return bytes.Repeat([]byte{1}, hw.MaxHandleLen+1), nil
}

func TestHandleTooLongRejected(t *testing.T) {
	fh := soft.NewFakeHardware()
	e := newEnv(t, fh)
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	// Forge a header whose device-slot handle is over the bound (the header
	// is unauthenticated input).
	v.hdr.deviceSlot().Handle = bytes.Repeat([]byte{7}, hw.MaxHandleLen+1)
	b, err := v.encodeWith(v.hdr.Generation, v.hdr.Generation)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.WriteFile(e.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(fh.Calls())
	if _, err := Open(e.path, pass, fh, e.ctr); err == nil || !strings.Contains(err.Error(), "handle") {
		t.Fatalf("Open with an oversized handle: %v", err)
	}
	if after := fh.Calls(); len(after) != before {
		t.Fatalf("backend called with an oversized handle: %v", after[before:])
	}

	// A backend that returns an oversized handle cannot create a vault
	// (it would write a file it later refuses to open).
	e2 := newEnv(t, longHandle{soft.NewFakeHardware()})
	if _, _, err := Create(e2.path, pass, e2.be, e2.ctr); err == nil {
		t.Fatal("Create accepted an oversized handle")
	}
	if _, err := os.Stat(e2.path); err == nil {
		t.Fatal("Create left a file behind")
	}
}
