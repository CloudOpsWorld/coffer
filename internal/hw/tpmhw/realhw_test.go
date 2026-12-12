//go:build realhw

package tpmhw

// Real-TPM check of the device backend (EnrollAuth/SecretAuth through
// salted sessions), e.g. on Windows via TBS. Build tag realhw AND
// COFFER_REAL_HW=1; per ruling R21 only the controller runs it, after
// telling the user.
//
// Safety (global constraints, real hardware):
//   - Skips unless the TPM is out of lockout, LOCKOUT_COUNTER is 0 and
//     owner auth is empty; fails loudly if LOCKOUT_COUNTER changed.
//   - The backend is built noDA, and the handle is checked to hold a noDA
//     object before it is ever loaded, so no failure (even one caused by a
//     bug in this code) can count toward the chip-wide lockout.
//   - Only the correct auth is ever used. Nothing persistent: no NV, no
//     EvictControl. Every transient object and session is flushed inside
//     each call (and the TPM connection closed in t.Cleanup, which makes
//     the OS resource manager flush anything left).

import (
	"bytes"
	"crypto/rand"
	"os"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

const (
	ptPermanent      = 0x200 // TPM_PT_PERMANENT
	ptLockoutCounter = 0x20E // TPM_PT_LOCKOUT_COUNTER
	permOwnerAuthSet = 1 << 0
	permInLockout    = 1 << 9
)

func realTPM(t *testing.T) *tpm2.TPM {
	t.Helper()
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 to touch the real TPM (creates and flushes transient noDA objects)")
	}
	tr, err := tpm2.OpenDevice()
	if err != nil {
		t.Fatalf("OpenDevice: %v", err)
	}
	tp := tpm2.New(tr)
	t.Cleanup(func() { _ = tp.Close() })
	m, err := tp.GetCapabilityProperties()
	if err != nil {
		t.Fatal(err)
	}
	perm, ok1 := m[ptPermanent]
	before, ok2 := m[ptLockoutCounter]
	if !ok1 || !ok2 {
		t.Fatal("TPM did not report TPM_PT_PERMANENT / TPM_PT_LOCKOUT_COUNTER")
	}
	if perm&permInLockout != 0 || before != 0 {
		t.Skipf("TPM in lockout (%v) or LOCKOUT_COUNTER=%d != 0: not touching it", perm&permInLockout != 0, before)
	}
	if perm&permOwnerAuthSet != 0 {
		t.Skip("owner auth is set: this test uses the empty owner auth only")
	}
	// Registered after the Close above, so it runs before it.
	t.Cleanup(func() {
		st, err := tp.LockoutStatus()
		if err != nil {
			t.Errorf("re-reading LOCKOUT_COUNTER: %v", err)
			return
		}
		if st.Counter != before {
			t.Errorf("!!! TPM LOCKOUT_COUNTER changed from %d to %d during this test !!!", before, st.Counter)
		}
	})
	return tp
}

func TestRealDeviceEnrollSecret(t *testing.T) {
	tp := realTPM(t)
	d := newDeviceNoDA("tpm2-realhw-test", Fixed(tp))
	auth := make([]byte, 32)
	if _, err := rand.Read(auth); err != nil {
		t.Fatal(err)
	}
	h, err := d.EnrollAuth([]byte("realhw-test-vault"), auth)
	if err != nil {
		t.Fatal(err)
	}
	// Never load a DA-protected object on the real TPM: check the
	// option reached the TPM before anything is loaded.
	sh, err := parseHandle(h, true)
	if err != nil {
		t.Fatalf("enrolled handle is not a noDA object handle: %v", err)
	}
	if sh.pub.Attributes&attrNoDA == 0 {
		t.Fatal("enrolled object is not noDA; refusing to load it")
	}
	if len(h) > hw.MaxHandleLen {
		t.Fatalf("handle of %d bytes", len(h))
	}
	s1, err := d.SecretAuth(h, auth, hw.Prompt{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := d.SecretAuth(h, auth, hw.Prompt{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 32 || !bytes.Equal(s1, s2) || bytes.Equal(s1, make([]byte, 32)) {
		t.Fatal("secret not a stable, non-zero 32-byte value")
	}
	t.Logf("handle %d bytes; round trip OK", len(h))
}
