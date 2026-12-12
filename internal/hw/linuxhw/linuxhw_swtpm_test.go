//go:build linux && swtpm

package linuxhw

// swtpm integration tests (build tag swtpm, Linux): each test starts its
// own simulator with fresh state (tpm2.StartSwtpm skips when swtpm is not
// installed). swtpm serves one connection at a time, so each test shares
// one *tpm2.TPM per simulator start.

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

var (
	auth1 = bytes.Repeat([]byte{0xA1}, 32)
	auth2 = bytes.Repeat([]byte{0xB2}, 32)
)

// lockSoon sets DA parameters so that exactly two more wrong attempts lock
// the TPM out (whatever its counter already is) with the given interval,
// and returns the number of wrong attempts before lockout.
func lockSoon(t *testing.T, tp *tpm2.TPM, interval uint32) int {
	t.Helper()
	st, err := tp.LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.SetDAParametersForTest(st.Counter+2, interval, interval); err != nil {
		t.Fatal(err)
	}
	if st, err = tp.LockoutStatus(); err != nil {
		t.Fatal(err)
	}
	if st.MaxTries <= st.Counter {
		t.Fatalf("DA state %+v: already locked out", st)
	}
	return int(st.MaxTries - st.Counter)
}

func TestEnrollAuthSecretRoundTrip(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	be := NewTPMBackend(tp)
	if be.Name() != "tpm2-linux" || be.Strength() != hw.StrengthHardware {
		t.Fatal("name/strength")
	}
	h, err := be.EnrollAuth([]byte("vault-id"), auth1)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) > hw.MaxHandleLen || h[0] != 1 {
		t.Fatalf("handle of %d bytes, version %d", len(h), h[0])
	}
	s1, err := be.SecretAuth(h, auth1, hw.Prompt{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := be.SecretAuth(h, auth1, hw.Prompt{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 32 || !bytes.Equal(s1, s2) || bytes.Equal(s1, make([]byte, 32)) {
		t.Fatal("secret not a stable 32-byte value")
	}
	// A second enrollment is a different secret.
	h2, err := be.EnrollAuth([]byte("vault-id"), auth1)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := be.SecretAuth(h2, auth1, hw.Prompt{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(s1, s3) {
		t.Fatal("two enrollments sealed the same secret")
	}
	if err := be.Delete(h); err != nil {
		t.Fatal(err)
	}
}

func TestWrongPassphraseIsAuthFail(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	be := NewTPMBackend(tp)
	h, err := be.EnrollAuth([]byte("v"), auth1)
	if err != nil {
		t.Fatal(err)
	}
	before, err := tp.LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	_, err = be.SecretAuth(h, auth2, hw.Prompt{})
	if !errors.Is(err, hw.ErrAuthFail) {
		t.Fatalf("wrong auth: %v, want hw.ErrAuthFail", err)
	}
	// The device object is DA-protected: the failure was counted.
	st, err := tp.LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	if st.Counter != before.Counter+1 {
		t.Fatalf("LOCKOUT_COUNTER %d -> %d, want +1 (DA-protected object)", before.Counter, st.Counter)
	}
	// The right auth still works (not locked out).
	if _, err := be.SecretAuth(h, auth1, hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceLockout(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	tries := lockSoon(t, tp, 600)
	be := NewTPMBackend(tp)
	h, err := be.EnrollAuth([]byte("v"), auth1)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < tries; i++ {
		if _, err := be.SecretAuth(h, auth2, hw.Prompt{}); !errors.Is(err, hw.ErrAuthFail) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	_, err = be.SecretAuth(h, auth1, hw.Prompt{})
	var le *hw.LockoutError
	if !errors.As(err, &le) || le.RetryAfter.Seconds() != 600 {
		t.Fatalf("locked out: %v, want *hw.LockoutError with 600s", err)
	}
}

func TestSealedObjectGone(t *testing.T) {
	sw := tpm2.StartSwtpm(t)
	h, err := NewTPMBackend(sw.TPM()).EnrollAuth([]byte("v"), auth1)
	if err != nil {
		t.Fatal(err)
	}
	sw.Restart(true) // wipe state: the TPM's seeds change, as after TPM2_Clear
	_, err = NewTPMBackend(sw.TPM()).SecretAuth(h, auth1, hw.Prompt{})
	if !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("after clear: %v, want hw.ErrHardwareGone", err)
	}
}

func TestNVCounterIncrements(t *testing.T) {
	sw := tpm2.StartSwtpm(t)
	tp := sw.TPM()
	c := NewNVCounter(tp, tpm2.CofferNVIndex)
	if c.Strength() != hw.StrengthHardware {
		t.Fatal("strength")
	}
	if _, ok := c.(hw.LegacyCounter); ok {
		t.Fatal("NV counter implements hw.LegacyCounter")
	}
	v0, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := tp.NVReadPublic(tpm2.CofferNVIndex)
	if err != nil || !pub.Written() || !pub.MatchesTemplate(tpm2.CounterPublic(tpm2.CofferNVIndex)) {
		t.Fatalf("index after setup: %+v, %v", pub, err)
	}
	for i := uint64(1); i <= 3; i++ {
		n, err := c.Increment()
		if err != nil || n != v0+i {
			t.Fatalf("Increment = %d, %v; want %d", n, err, v0+i)
		}
		if r, err := c.Read(); err != nil || r != n {
			t.Fatalf("Read = %d, %v; want %d", r, err, n)
		}
	}
	// A second counter on the same index (another process) agrees and
	// does not redefine; OpenNVCounter reads the same value.
	if r, err := OpenNVCounter(tp, tpm2.CofferNVIndex).Read(); err != nil || r != v0+3 {
		t.Fatalf("OpenNVCounter Read = %d, %v", r, err)
	}
	// The value survives a TPM restart.
	sw.Restart(false)
	tp = sw.TPM()
	if r, err := OpenNVCounter(tp, tpm2.CofferNVIndex).Read(); err != nil || r != v0+3 {
		t.Fatalf("after restart: %d, %v", r, err)
	}
}

func TestNVCounterForeignIndexRefused(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	foreign := tpm2.CounterPublic(tpm2.CofferNVIndex)
	foreign.Attributes &^= tpm2.NVNoDA // a DA-protected counter: not coffer's
	if err := tp.DefineNVSpaceForTest(foreign, nil); err != nil {
		t.Fatal(err)
	}
	c := NewNVCounter(tp, tpm2.CofferNVIndex)
	if _, err := c.Read(); !errors.Is(err, tpm2.ErrForeignIndex) {
		t.Fatalf("Read: %v", err)
	}
	if _, err := c.Increment(); !errors.Is(err, tpm2.ErrForeignIndex) {
		t.Fatalf("Increment: %v", err)
	}
	// Untouched: still never written.
	pub, err := tp.NVReadPublic(tpm2.CofferNVIndex)
	if err != nil || pub.Written() || !pub.Equal(foreign) {
		t.Fatalf("foreign index changed: %+v, %v", pub, err)
	}
}

func TestNVCounterGoneNotRedefined(t *testing.T) {
	sw := tpm2.StartSwtpm(t)
	tp := sw.TPM()
	if _, err := NewNVCounter(tp, tpm2.CofferNVIndex).Read(); err != nil {
		t.Fatal(err)
	}
	// Remove coffer's index the way NVUndefine does on real hardware
	// (salted HMAC session bound to the checked public area).
	srk, srkPub, err := tp.CreatePrimaryECC(tpm2.RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.NVUndefine(tpm2.CofferNVIndex, s.WithAuth(nil), tpm2.CounterPublic(tpm2.CofferNVIndex)); err != nil {
		t.Fatal(err)
	}
	_ = tp.CloseSession(s)
	_ = tp.FlushContext(srk)

	_, err = OpenNVCounter(tp, tpm2.CofferNVIndex).Read()
	if !errors.Is(err, tpmhw.ErrCounterGone) || !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("missing index: %v", err)
	}
	if _, err := tp.NVReadPublic(tpm2.CofferNVIndex); err == nil {
		t.Fatal("OpenNVCounter redefined the index")
	}
}

func TestPINConfirm(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	var prompts []string
	pin := []byte("1234")
	p := NewPINPresence(tp, t.TempDir(), func(prompt string) ([]byte, error) {
		prompts = append(prompts, prompt)
		return append([]byte(nil), pin...), nil
	})
	pr := hw.Prompt{Item: "github", Requester: "git", Reason: "unlock"}
	if err := p.Confirm(context.Background(), pr); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("before enrollment: %v", err)
	}
	if err := p.(PINEnroller).EnrollPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if err := p.Confirm(context.Background(), pr); err != nil {
		t.Fatalf("right PIN: %v", err)
	}
	if len(prompts) != 1 || prompts[0] != "coffer: unlock github for git" {
		t.Fatalf("prompts %q", prompts)
	}
	pin = []byte("9999")
	if err := p.Confirm(context.Background(), pr); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("wrong PIN: %v", err)
	}
	// Re-enrolling replaces the PIN.
	if err := p.(PINEnroller).EnrollPIN([]byte("9999")); err != nil {
		t.Fatal(err)
	}
	if err := p.Confirm(context.Background(), pr); err != nil {
		t.Fatalf("new PIN: %v", err)
	}
}

func TestPINLockoutMessage(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	tries := lockSoon(t, tp, 1800)
	asked := 0
	p := NewPINPresence(tp, t.TempDir(), func(string) ([]byte, error) {
		asked++
		return []byte("0000"), nil
	})
	if err := p.(PINEnroller).EnrollPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < tries; i++ {
		if err := p.Confirm(context.Background(), hw.Prompt{Item: "x"}); !errors.Is(err, hw.ErrDenied) {
			t.Fatalf("wrong PIN %d: %v", i, err)
		}
	}
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x"})
	var le *hw.LockoutError
	if !errors.As(err, &le) || !strings.Contains(err.Error(), "wait 30 min") {
		t.Fatalf("locked out: %v", err)
	}
	if asked != tries {
		t.Fatalf("asked %d times; a locked-out TPM must not prompt", asked)
	}
}
