package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// errBackend is the fake hardware backend whose Secret fails with err
// (nil: works).
type errBackend struct {
	*soft.FakeHardware
	err error
}

func (b *errBackend) Secret(h []byte, p hw.Prompt) ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.FakeHardware.Secret(h, p)
}

// errPresence refuses with err.
type errPresence struct{ err error }

func (p errPresence) Confirm(context.Context, hw.Prompt) error { return p.err }

var testLockout = fmt.Errorf("presence PIN: the TPM is locked out after too many wrong PINs; wait 10 min: %w",
	&hw.LockoutError{RetryAfter: 10 * time.Minute})

// Final-review I3: a hardware lockout at unlock reaches the client as
// ErrLockedOut with the wait, and is audited with decision "lockout"; an
// unusable device backend is ErrDeviceUnavailable ("device-unavailable"),
// never "presence unavailable" (which means no terminal).
func TestUnlockLockoutAndDeviceUnavailable(t *testing.T) {
	be := &errBackend{}
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		be.FakeHardware = s.Backend.(*soft.FakeHardware)
		s.Backend = be
	})
	c := e.client(t)
	for _, tc := range []struct {
		err      error
		code     error
		decision string
		text     string
	}{
		{testLockout, ErrLockedOut, "lockout", "wait 10 min"},
		{fmt.Errorf("%w: Windows Hello: %w", hw.ErrUnavailable, &hw.LockoutError{}), ErrLockedOut, "lockout", "locked out"},
		{fmt.Errorf("%w: the TPM is not reachable (test)", hw.ErrUnavailable), ErrDeviceUnavailable, "device-unavailable", "fake-hardware device backend"},
	} {
		be.err = tc.err
		_, err := c.Unlock(pass)
		if !errors.Is(err, tc.code) || errors.Is(err, ErrPresenceUnavailable) || !strings.Contains(err.Error(), tc.text) {
			t.Fatalf("unlock with %v: %v", tc.err, err)
		}
		uf, _ := lastOfKind(e.events(t), audit.KindUnlockFailed)
		if uf.Decision != tc.decision {
			t.Fatalf("unlock-failed entry %+v, want decision %q", uf, tc.decision)
		}
	}
	be.err = nil
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
}

// A presence lockout on a secret use is ErrLockedOut with decision
// "lockout"; a passwd whose device step fails is on record.
func TestUseLockoutAndPasswdErrorsAudited(t *testing.T) {
	e := newEnv(t, errPresence{testLockout}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	_, err := c.Get("github")
	if !errors.Is(err, ErrLockedOut) || !strings.Contains(err.Error(), "wait 10 min") {
		t.Fatalf("get: %v", err)
	}
	if d, _ := lastOfKind(e.events(t), audit.KindDenied); d.Decision != "lockout" {
		t.Fatalf("denied entry %+v", d)
	}
	if err := c.Passwd([]byte("another long passphrase")); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("passwd: %v", err)
	}
	if d, _ := lastOfKind(e.events(t), audit.KindDenied); d.Decision != "lockout" || d.Method != "passwd" {
		t.Fatalf("passwd entry %+v", d)
	}

	// The device step of passwd fails (presence fine): refused and on
	// record, not just an error to the client.
	be := &errBackend{}
	e = newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		be.FakeHardware = s.Backend.(*soft.FakeHardware)
		s.Backend = be
	})
	c = e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		err      error
		decision string
	}{
		{testLockout, "lockout"},
		{errors.New("tpm: transient failure (test)"), "error"},
	} {
		be.err = tc.err
		if err := c.Passwd([]byte("another long passphrase")); err == nil {
			t.Fatal("passwd succeeded with a failing device")
		}
		if d, _ := lastOfKind(e.events(t), audit.KindDenied); d.Decision != tc.decision || d.Method != "passwd" {
			t.Fatalf("passwd with %v: entry %+v", tc.err, d)
		}
	}
}
