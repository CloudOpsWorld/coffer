//go:build swtpm && linux

package tpm2

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
)

// recorder keeps a copy of every command and response on the wire, the
// way a bus sniffer (or tpm2-tools tracing) would see them.
type recorder struct {
	Transport
	cmds, rsps [][]byte
}

func (r *recorder) Send(cmd []byte) ([]byte, error) {
	r.cmds = append(r.cmds, append([]byte(nil), cmd...))
	out, err := r.Transport.Send(cmd)
	if err == nil {
		r.rsps = append(r.rsps, append([]byte(nil), out...))
	}
	return out, err
}

func (r *recorder) sawInCommands(v []byte) bool  { return sawIn(r.cmds, v) }
func (r *recorder) sawInResponses(v []byte) bool { return sawIn(r.rsps, v) }

func sawIn(msgs [][]byte, v []byte) bool {
	for _, m := range msgs {
		if bytes.Contains(m, v) {
			return true
		}
	}
	return false
}

// sessionFixture starts swtpm, records the wire, creates the SRK and a
// salted HMAC session.
func sessionFixture(t *testing.T, extra ...string) (*Swtpm, *TPM, *recorder, Handle, Public, *HMACSession) {
	t.Helper()
	sw := StartSwtpm(t, extra...)
	tr, err := sw.Open()
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{Transport: tr}
	tp := New(rec)
	srk, srkPub, err := tp.CreatePrimaryECC(RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(srk) })
	s, err := tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.CloseSession(s) })
	return sw, tp, rec, srk, srkPub, s
}

func TestSaltedSessionUnseal(t *testing.T) {
	_, tp, rec, srk, srkPub, s := sessionFixture(t)
	secret, err := tp.GetRandom(32)
	if err != nil {
		t.Fatal(err)
	}
	// GetRandom returned secret in clear (it runs without a session), so
	// only the traffic after it is checked.
	nc, nr := len(rec.cmds), len(rec.rsps)
	// The trailing zero exercises the TPM's trailing-zero removal on both
	// the HMAC key and the CFB key.
	auth := []byte("object-auth-value\x00")
	priv, pub, err := tp.CreateSealed(srk, secret, auth, true, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := tp.Load(srk, priv, pub, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj) })
	got, err := tp.Unseal(obj, s.WithAuth(auth))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unsealed data differs")
	}
	if sawIn(rec.cmds[nc:], secret[:16]) {
		t.Fatal("sealed data crossed the wire in a command")
	}
	if sawIn(rec.rsps[nr:], secret[:16]) {
		t.Fatal("sealed data crossed the wire in a response")
	}
	if rec.sawInCommands([]byte("object-auth-value")) || rec.sawInResponses([]byte("object-auth-value")) {
		t.Fatal("authValue crossed the wire")
	}

	// Policy session: PolicyAuthValue, then an encrypted Unseal of an
	// object whose authPolicy is exactly that policy.
	priv2, pub2, err := tp.createSealed(srk, secret, auth, true, policyAuthValueDigest(), s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	obj2, err := tp.Load(srk, priv2, pub2, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj2) })
	ps, err := tp.StartSaltedSession(srk, srkPub, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.CloseSession(ps) })
	if err := tp.PolicyAuthValue(ps); err != nil {
		t.Fatal(err)
	}
	n := len(rec.rsps)
	got, err = tp.Unseal(obj2, ps.WithAuth(auth))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) || sawIn(rec.rsps[n:], secret[:16]) {
		t.Fatal("policy-session unseal: wrong data or plaintext on the wire")
	}
}

// TestNVUndefineWithHMACSession: the owner-authorized undefine under a
// salted HMAC session (the real-hardware path of the Task 4 ruling).
func TestNVUndefineWithHMACSession(t *testing.T) {
	_, tp, _, _, _, s := sessionFixture(t)
	if err := tp.NVDefineCounter(testNVIndex, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.NVUndefine(testNVIndex, PasswordSession(nil), CounterPublic(testNVIndex)) })
	if err := tp.NVIncrement(testNVIndex); err != nil {
		t.Fatal(err)
	}
	if err := tp.NVUndefine(testNVIndex, s.WithAuth(nil), CounterPublic(testNVIndex)); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.NVReadPublic(testNVIndex); !isHandleErr(err) {
		t.Fatalf("after undefine: %v", err)
	}
}

func TestWrongAuthFails(t *testing.T) {
	_, tp, _, srk, _, s := sessionFixture(t)
	secret := []byte("wrong-auth-test-secret")
	auth := []byte("right")
	for _, noDA := range []bool{true, false} {
		priv, pub, err := tp.CreateSealed(srk, secret, auth, noDA, s.WithAuth(nil))
		if err != nil {
			t.Fatal(err)
		}
		obj, err := tp.Load(srk, priv, pub, s.WithAuth(nil))
		if err != nil {
			t.Fatal(err)
		}
		_, err = tp.Unseal(obj, s.WithAuth([]byte("wrong")))
		var rc *RCError
		if !errors.As(err, &rc) || !rc.IsAuthFail() {
			t.Fatalf("noDA=%v wrong auth: %v", noDA, err)
		}
		// The TPM keeps nonceTPM on failure: the same session still works.
		got, err := tp.Unseal(obj, s.WithAuth(auth))
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("noDA=%v right auth after a failure: %q %v", noDA, got, err)
		}
		_ = tp.FlushContext(obj)
	}
}

// TestLockoutAfterFailures runs against swtpm only, never a real TPM. swtpm
// has no command-line DA threshold (swtpm(8) --flags covers only init and
// startup), so the threshold is lowered with TPM2_DictionaryAttackParameters
// on the fresh state's empty lockoutAuth.
func TestLockoutAfterFailures(t *testing.T) {
	_, tp, _, srk, _, s := sessionFixture(t)
	if err := tp.SetDAParametersForTest(2, 600, 600); err != nil {
		t.Fatal(err)
	}
	priv, pub, err := tp.CreateSealed(srk, []byte("lockout-test"), []byte("right"), false, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := tp.Load(srk, priv, pub, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj) })
	authFails, locked := 0, false
	for i := 0; i < 5 && !locked; i++ {
		_, err := tp.Unseal(obj, s.WithAuth([]byte("wrong")))
		var rc *RCError
		switch {
		case errors.As(err, &rc) && rc.IsLockout():
			locked = true
		case errors.As(err, &rc) && rc.IsAuthFail():
			authFails++
		default:
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if !locked || authFails == 0 {
		t.Fatalf("locked=%v after %d auth failures", locked, authFails)
	}
	// Locked out: even the right auth is refused.
	_, err = tp.Unseal(obj, s.WithAuth([]byte("right")))
	var rc *RCError
	if !errors.As(err, &rc) || !rc.IsLockout() {
		t.Fatalf("right auth while locked out: %v", err)
	}
	st, err := tp.LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	if !st.LockedOut() || st.RetryAfter() != 600*time.Second {
		t.Fatalf("lockout status %+v", st)
	}
	// Task 6 maps this to hw.LockoutError; the mapping carries RetryAfter.
	var e error = &hw.LockoutError{RetryAfter: st.RetryAfter()}
	var le *hw.LockoutError
	if !errors.As(e, &le) || le.RetryAfter != 600*time.Second || !strings.Contains(e.Error(), "10m0s") {
		t.Fatalf("lockout error %v", e)
	}
}
