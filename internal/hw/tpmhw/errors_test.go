package tpmhw

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

func TestObjectGoneMapping(t *testing.T) {
	gone := []uint32{
		0x18B, // TPM_RC_HANDLE, handle 1 (parent)
		0x08B, // TPM_RC_HANDLE
		0x19F, // TPM_RC_INTEGRITY, handle 1
		0x1DF, // TPM_RC_INTEGRITY, parameter 1 (inPrivate)
	}
	for _, c := range gone {
		if !isObjectGone(&tpm2.RCError{Code: c}) {
			t.Errorf("0x%X not treated as object gone", c)
		}
	}
	notGone := []error{
		&tpm2.RCError{Code: 0x98E},        // AUTH_FAIL (session 1)
		&tpm2.RCError{Code: 0x921},        // LOCKOUT
		&tpm2.RCError{Code: 0x902},        // OBJECT_MEMORY
		&tpm2.RCError{Code: 0x80280400},   // TBS blocked
		errors.New("tpm2: write: broken"), // transport
		nil,
	}
	for _, e := range notGone {
		if isObjectGone(e) {
			t.Errorf("%v treated as object gone", e)
		}
	}
}

func TestUnsealErrorMapping(t *testing.T) {
	st := func() (tpm2.LockoutStatus, error) {
		return tpm2.LockoutStatus{Counter: 32, MaxTries: 32, Interval: 7200 * time.Second}, nil
	}
	for _, c := range []uint32{0x98E, 0x9A2} { // AUTH_FAIL, BAD_AUTH (session 1)
		if err := mapUnsealErr(&tpm2.RCError{Code: c}, st); !errors.Is(err, hw.ErrAuthFail) {
			t.Errorf("0x%X -> %v", c, err)
		}
	}
	err := mapUnsealErr(&tpm2.RCError{Code: 0x921}, st)
	var le *hw.LockoutError
	if !errors.As(err, &le) || le.RetryAfter != 2*time.Hour {
		t.Fatalf("lockout -> %v", err)
	}
	other := &tpm2.RCError{Code: 0x902}
	if err := mapUnsealErr(other, st); errors.Is(err, hw.ErrAuthFail) || !errors.As(err, new(*tpm2.RCError)) {
		t.Fatalf("other -> %v", err)
	}
}

func TestPromptText(t *testing.T) {
	got := promptText(hw.Prompt{Item: "github\x1b[2J", Requester: "git", Reason: "unlock"})
	if got != "coffer: unlock github?[2J for git" {
		t.Fatalf("%q", got)
	}
	if got := promptText(hw.Prompt{Item: "vault", Reason: "unlock"}); got != "coffer: unlock vault" {
		t.Fatalf("%q", got)
	}
}

func TestPINAuthDerivation(t *testing.T) {
	a, b := pinAuth([]byte("1234")), pinAuth([]byte("1234"))
	if len(a) != 32 || string(a) != string(b) {
		t.Fatal("pinAuth not a deterministic 32-byte value")
	}
	if string(pinAuth([]byte("1235"))) == string(a) || string(a) == "1234" {
		t.Fatal("pinAuth does not depend on the PIN / leaks it")
	}
}

func TestAskPIN(t *testing.T) {
	ctx := context.Background()
	pin, err := askPIN(ctx, func(p string) ([]byte, error) {
		if p != "the prompt" {
			t.Errorf("prompt %q", p)
		}
		return []byte("1234"), nil
	}, "the prompt")
	if err != nil || string(pin) != "1234" {
		t.Fatalf("%q, %v", pin, err)
	}
	cases := map[string]func(string) ([]byte, error){
		"empty":  func(string) ([]byte, error) { return nil, nil },
		"denied": func(string) ([]byte, error) { return nil, hw.ErrDenied },
		"eof":    func(string) ([]byte, error) { return nil, io.EOF },
	}
	for name, ask := range cases {
		if _, err := askPIN(ctx, ask, "p"); !errors.Is(err, hw.ErrDenied) {
			t.Errorf("%s: %v, want ErrDenied", name, err)
		}
	}
	if _, err := askPIN(ctx, func(string) ([]byte, error) { return nil, errors.New("no pinentry") }, "p"); !errors.Is(err, hw.ErrUnavailable) {
		t.Errorf("ask failure: %v, want ErrUnavailable", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := askPIN(cctx, func(string) ([]byte, error) { t.Error("asked after cancel"); return nil, nil }, "p"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestLockoutWaitText(t *testing.T) {
	err := lockoutError(tpm2.LockoutStatus{Counter: 3, MaxTries: 3, Interval: 7200 * time.Second}, true)
	if !strings.Contains(err.Error(), "wait 120 min") || !errors.As(err, new(*hw.LockoutError)) {
		t.Fatalf("%v", err)
	}
	if err := lockoutError(tpm2.LockoutStatus{Counter: 3, MaxTries: 3, Interval: 61 * time.Second}, true); !strings.Contains(err.Error(), "wait 2 min") {
		t.Fatalf("%v", err)
	}
	if err := lockoutError(tpm2.LockoutStatus{}, false); !strings.Contains(err.Error(), "wait") {
		t.Fatalf("%v", err)
	}
}

// noTPM is an opener that must not be reached.
func noTPM(t *testing.T) Opener {
	return func() (*tpm2.TPM, func(), error) {
		t.Error("TPM opened")
		return nil, nil, errors.New("no TPM in this test")
	}
}

func TestPINNotEnrolledIsUnavailable(t *testing.T) {
	p := NewPINPresence(noTPM(t), t.TempDir(), func(string) ([]byte, error) {
		t.Error("asked for a PIN that was never enrolled")
		return nil, nil
	})
	if err := p.Confirm(context.Background(), hw.Prompt{Item: "x"}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestPINFileGarbageIsUnavailable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, pinFile), []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewPINPresence(noTPM(t), dir, func(string) ([]byte, error) { t.Error("asked"); return nil, nil })
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x"})
	if !errors.Is(err, hw.ErrUnavailable) || !errors.Is(err, ErrBadHandle) {
		t.Fatalf("%v", err)
	}
}

func TestDeviceRefusesNonAuthAndEmptyAuth(t *testing.T) {
	d := NewDevice("tpm2-test", noTPM(t))
	if d.Name() != "tpm2-test" || d.Strength() != hw.StrengthHardware {
		t.Fatal("name/strength")
	}
	var _ hw.AuthBackend = d
	if _, err := d.Enroll([]byte("v")); err == nil {
		t.Fatal("Enroll without auth succeeded")
	}
	if _, err := d.Secret(validHandle(t, false), hw.Prompt{}); err == nil {
		t.Fatal("Secret without auth succeeded")
	}
	if _, err := d.EnrollAuth([]byte("v"), nil); err == nil {
		t.Fatal("EnrollAuth with empty auth succeeded")
	}
	if _, err := d.SecretAuth(validHandle(t, false), nil, hw.Prompt{}); err == nil {
		t.Fatal("SecretAuth with empty auth succeeded")
	}
	if _, err := d.SecretAuth([]byte{9, 9}, []byte("auth"), hw.Prompt{}); !errors.Is(err, ErrBadHandle) {
		t.Fatalf("garbage handle: %v", err)
	}
	if err := d.Delete(validHandle(t, false)); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := d.Delete([]byte{9}); !errors.Is(err, ErrBadHandle) {
		t.Fatalf("Delete garbage: %v", err)
	}
}

// An all-zero PIN is a wiped buffer, never a typed PIN: refused before the
// TPM is opened, so the stored PIN object is not replaced (agent r4 S1).
func TestEnrollPINRefusesAllZero(t *testing.T) {
	p := NewPINPresence(noTPM(t), t.TempDir(), func(string) ([]byte, error) { return nil, nil })
	if err := p.EnrollPIN(make([]byte, 6)); err == nil {
		t.Fatal("an all-zero PIN was enrolled")
	}
}

// EnrollPIN consumes the PIN: it is zeroed once used, even when the
// enrollment fails (r4 fix round 3: no PIN copy across the handle write).
func TestEnrollPINZeroesPIN(t *testing.T) {
	p := NewPINPresence(func() (*tpm2.TPM, func(), error) { return nil, nil, errors.New("no TPM here") },
		t.TempDir(), func(string) ([]byte, error) { return nil, nil })
	pin := []byte("482916")
	_ = p.EnrollPIN(pin)
	for _, b := range pin {
		if b != 0 {
			t.Fatal("EnrollPIN left the PIN in its buffer")
		}
	}
}
