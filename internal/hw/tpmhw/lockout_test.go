package tpmhw

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// propsTransport answers TPM2_GetCapability(TPM_PROPERTIES) with the
// given dictionary-attack properties (fixed range: none; variable range:
// the four TPM_PT_LOCKOUT_* values) and fails any other command.
type propsTransport struct {
	st    tpm2.LockoutStatus
	calls int
}

func (p *propsTransport) Send(cmd []byte) ([]byte, error) {
	p.calls++
	if len(cmd) < 10 || binary.BigEndian.Uint32(cmd[6:]) != 0x17A { // TPM_CC_GetCapability
		return nil, errors.New("propsTransport: unexpected command")
	}
	var props [][2]uint32
	if p.calls%2 == 0 {
		props = [][2]uint32{{0x20E, p.st.Counter}, {0x20F, p.st.MaxTries},
			{0x210, uint32(p.st.Interval / time.Second)}, {0x211, uint32(p.st.Recovery / time.Second)}}
	}
	b := []byte{0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0} // header, moreData
	b = binary.BigEndian.AppendUint32(b, 6)            // TPM_CAP_TPM_PROPERTIES
	b = binary.BigEndian.AppendUint32(b, uint32(len(props)))
	for _, kv := range props {
		b = binary.BigEndian.AppendUint32(b, kv[0])
		b = binary.BigEndian.AppendUint32(b, kv[1])
	}
	binary.BigEndian.PutUint32(b[2:], uint32(len(b)))
	return b, nil
}

func (p *propsTransport) Close() error { return nil }

func pinWithStatus(t *testing.T, st tpm2.LockoutStatus, ask func(string) ([]byte, error)) *PINPresence {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, pinFile), validHandle(t, false), 0o600); err != nil {
		t.Fatal(err)
	}
	tp := tpm2.New(&propsTransport{st: st})
	return NewPINPresence(Fixed(tp), dir, ask)
}

// Audit D-08 (b): maxTries 0 locks every DA-protected object for good:
// the PIN is not asked for, and the message offers no wait.
func TestPINLockoutMaxTriesZero(t *testing.T) {
	p := pinWithStatus(t, tpm2.LockoutStatus{MaxTries: 0, Interval: 2 * time.Hour},
		func(string) ([]byte, error) { t.Error("asked for a PIN that cannot be checked"); return nil, nil })
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x"})
	var le *hw.LockoutError
	if !errors.As(err, &le) || le.RetryAfter != 0 {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "wait ") || !strings.Contains(err.Error(), "waiting does not help") {
		t.Fatalf("message: %v", err)
	}
}

// Audit D-08 (c): with DA disabled (lockoutInterval 0) a leftover counter
// is no lockout: the PIN is asked for.
func TestPINNoLockoutWhenDADisabled(t *testing.T) {
	asked := false
	p := pinWithStatus(t, tpm2.LockoutStatus{Counter: 9, MaxTries: 3, Interval: 0},
		func(string) ([]byte, error) { asked = true; return nil, hw.ErrDenied })
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x"})
	if !asked || !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("asked %v, %v", asked, err)
	}
}

// Audit D-08 (a): a lockout is the TPM's, counted from wrong PINs and
// wrong vault passphrases alike, never blamed on PINs alone.
func TestLockoutTextNamesTheTPMWideCounter(t *testing.T) {
	p := pinWithStatus(t, tpm2.LockoutStatus{Counter: 3, MaxTries: 3, Interval: 2 * time.Hour},
		func(string) ([]byte, error) { t.Error("asked while locked out"); return nil, nil })
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x"})
	var le *hw.LockoutError
	if !errors.As(err, &le) || le.RetryAfter != 2*time.Hour {
		t.Fatalf("%v", err)
	}
	msg := err.Error()
	if strings.Contains(msg, "after too many wrong PINs") || !strings.Contains(msg, "dictionary-attack lockout") ||
		!strings.Contains(msg, "passphrases") || !strings.Contains(msg, "wait 120 min") {
		t.Fatalf("message: %v", msg)
	}
	// The device (vault passphrase) path uses the same rules and words.
	st := func() (tpm2.LockoutStatus, error) { return tpm2.LockoutStatus{MaxTries: 0, Interval: time.Hour}, nil }
	err = mapUnsealErr(&tpm2.RCError{Code: 0x921}, st)
	if !errors.As(err, &le) || le.RetryAfter != 0 || !strings.Contains(err.Error(), "waiting does not help") {
		t.Fatalf("device path: %v", err)
	}
}
