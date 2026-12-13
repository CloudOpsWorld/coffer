package transfer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

func count(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// With a hardware backend the pending request's seed is sealed under the
// device secret of a temporary key (no key material in the data
// directory); status reads only public data (no device call); the key is
// deleted on completion/clear, replacement and expiry. Without one, the
// Plan 1 file key is kept.
func TestPendingSeedSealedWithHardware(t *testing.T) {
	m := newMachine(t)
	m.use()
	fake := soft.NewFakeHardware()
	hw.Register(fake.Name(), func(string) (hw.Backend, error) { return fake, nil }) // for status/expiry (no backend given)
	req, err := NewRequestWith(fake)
	if err != nil {
		t.Fatal(err)
	}
	fp := req.Fingerprint()
	req.Wipe()
	kb, err := os.ReadFile(filepath.Join(m.dir, pendingKeyName))
	if err != nil {
		t.Fatal(err)
	}
	var hk hwKeyFile
	if err := json.Unmarshal(kb, &hk); err != nil || hk.Backend != "fake-hardware" || len(hk.Handle) == 0 ||
		hk.Fingerprint != fp {
		t.Fatalf("key file %s (%v): want the hardware key's handle and the public fingerprint", kb, err)
	}
	if c := fake.Calls(); count(c, "Enroll") != 1 || count(c, "Secret:pending enrollment request") != 1 {
		t.Fatalf("calls %q: want one Enroll and one Secret", c)
	}

	// Status: no device call.
	before := len(fake.Calls())
	if gfp, exp, err := PendingStatus(); err != nil || gfp != fp || exp.IsZero() {
		t.Fatalf("PendingStatus = %q %v %v", gfp, exp, err)
	}
	if len(fake.Calls()) != before {
		t.Fatalf("PendingStatus called the device: %q", fake.Calls()[before:])
	}

	// Load: unsealed with the device secret.
	got, err := LoadRequestWith(fake)
	if err != nil || got.Fingerprint() != fp {
		t.Fatalf("LoadRequestWith: %v", err)
	}
	got.Wipe()

	// The device secret is what seals it: another device cannot open it.
	other := soft.NewFakeHardware()
	if _, err := LoadRequestWith(other); err == nil {
		t.Fatal("a different device opened the request")
	}

	// Replacement deletes the earlier key; clear deletes the current one.
	r2, err := NewRequestWith(fake)
	if err != nil {
		t.Fatal(err)
	}
	r2.Wipe()
	if c := fake.Calls(); count(c, "Delete") != 1 || count(c, "Enroll") != 2 {
		t.Fatalf("after replacement: %q", c)
	}
	if err := ClearPendingWith(fake); err != nil {
		t.Fatal(err)
	}
	if c := fake.Calls(); count(c, "Delete") != 2 {
		t.Fatalf("after clear: %q", c)
	}

	// Expiry (seen by status, without a backend: hw.Lookup) deletes it too,
	// without asking the device for the secret.
	r3, err := NewRequestWith(fake)
	if err != nil {
		t.Fatal(err)
	}
	r3.Wipe()
	secrets := count(fake.Calls(), "Secret:")
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(16 * time.Minute) }
	if _, _, err := PendingStatus(); !errors.Is(err, ErrExpired) {
		t.Fatalf("PendingStatus after expiry: %v", err)
	}
	if c := fake.Calls(); count(c, "Delete") != 3 || count(c, "Secret:") != secrets {
		t.Fatalf("after expiry: %q", c)
	}
	// Every deletion of a request key went through DeleteRequestKey, which
	// refuses vault keys (A-02 hardening): never the plain Delete.
	if c := fake.Calls(); countCalls(c, "DeleteRequestKey") != 3 || countCalls(c, "Delete") != 0 {
		t.Fatalf("request keys deleted with Delete: %q", c)
	}
	for _, f := range []string{pendingName, pendingKeyName} {
		if _, err := os.Stat(filepath.Join(m.dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left after expiry: %v", f, err)
		}
	}
	now = time.Now

	// Software backend: the Plan 1 file key, no device call.
	before = len(fake.Calls())
	r4, err := NewRequestWith(soft.NewNone())
	if err != nil {
		t.Fatal(err)
	}
	r4.Wipe()
	if kb, _ := os.ReadFile(filepath.Join(m.dir, pendingKeyName)); len(kb) != 32 {
		t.Fatalf("software request key file: %d bytes, want the 32-byte file key", len(kb))
	}
	if r, err := LoadRequest(); err != nil {
		t.Fatal(err)
	} else {
		r.Wipe()
	}
	if len(fake.Calls()) != before || slices.Contains(fake.Calls()[before:], "Enroll") {
		t.Fatal("a software request used the device")
	}
}
