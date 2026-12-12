//go:build realhw

package tpm2

// Real-TPM checks of the salted-session wire path (HMAC, cpHash/rpHash,
// AES-CFB parameter encryption) that otherwise is tested only against the
// in-package fake. Build tag realhw AND COFFER_REAL_HW=1; per ruling R21
// only the controller runs them, after telling the user.
//
// Safety (global constraints, real hardware):
//   - Skips unless the TPM is out of lockout, LOCKOUT_COUNTER is 0 and
//     owner auth is empty; fails loudly if LOCKOUT_COUNTER changed.
//   - Every object is noDA (the SRK template is noDA; sealed objects are
//     created with noDA=true), so no failure, including one caused by a
//     bug in this client's HMAC, can count toward the chip-wide lockout.
//   - Never a wrong auth; nothing persistent (no EvictControl, no NV);
//     every transient handle and session is flushed in t.Cleanup.

import (
	"bytes"
	"crypto/rand"
	"os"
	"testing"
)

const (
	permOwnerAuthSet = 1 << 0 // TPMA_PERMANENT.ownerAuthSet
	permInLockout    = 1 << 9 // TPMA_PERMANENT.inLockout
)

// realSessionTPM opens the real TPM after the safety checks and registers
// the closing lockout-counter check. It returns the TPM and the SRK.
func realSessionTPM(t *testing.T) (*TPM, Handle, Public) {
	t.Helper()
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 to touch the real TPM (creates and flushes transient noDA objects)")
	}
	tr, err := OpenDevice()
	if err != nil {
		t.Fatalf("OpenDevice: %v", err)
	}
	tp := New(tr)
	t.Cleanup(func() { _ = tp.Close() })
	m, err := tp.GetCapabilityProperties()
	if err != nil {
		t.Fatal(err)
	}
	perm, ok1 := m[0x200] // TPM_PT_PERMANENT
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
	// Runs after every flush below (cleanups run last-registered first).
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
	srk, srkPub, err := tp.CreatePrimaryECC(RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(srk) })
	if srkPub.Attributes&objNoDA == 0 {
		t.Fatal("SRK is not noDA")
	}
	return tp, srk, srkPub
}

// realSealed creates and loads a noDA sealed object under srk through s,
// flushed in t.Cleanup.
func realSealed(t *testing.T, tp *TPM, srk Handle, s *HMACSession, secret, objAuth, policy []byte) Handle {
	t.Helper()
	priv, pub, err := tp.createSealed(srk, secret, objAuth, true, policy, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	if pub.Attributes&objNoDA == 0 {
		t.Fatal("sealed object is not noDA") // never load a DA-protected object here
	}
	obj, err := tp.Load(srk, priv, pub, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj) })
	return obj
}

func randBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRealSaltedSessionUnseal(t *testing.T) {
	tp, srk, srkPub := realSessionTPM(t)
	s, err := tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.CloseSession(s) })
	secret, objAuth := randBytes(t, 32), randBytes(t, 16)
	obj := realSealed(t, tp, srk, s, secret, objAuth, nil)
	got, err := tp.Unseal(obj, s.WithAuth(objAuth))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unsealed data differs")
	}
}

// TestRealPolicyAuthValueSession: transient only (an object whose
// authPolicy is the PolicyAuthValue digest, and a policy session).
func TestRealPolicyAuthValueSession(t *testing.T) {
	tp, srk, srkPub := realSessionTPM(t)
	s, err := tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.CloseSession(s) })
	secret, objAuth := randBytes(t, 32), randBytes(t, 16)
	obj := realSealed(t, tp, srk, s, secret, objAuth, policyAuthValueDigest())
	ps, err := tp.StartSaltedSession(srk, srkPub, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.CloseSession(ps) })
	if err := tp.PolicyAuthValue(ps); err != nil {
		t.Fatal(err)
	}
	got, err := tp.Unseal(obj, ps.WithAuth(objAuth))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unsealed data differs")
	}
}
