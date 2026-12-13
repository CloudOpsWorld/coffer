package tpmhw

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"coffer/internal/crypto/sym"
	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// pinInfo is the HKDF info for the presence PIN's authValue.
const pinInfo = "coffer presence pin v1"

// pinFile holds the PIN object's handle (same format as a device handle)
// in the presence directory.
const pinFile = "presence-pin.tpm2"

// pinAuth derives the PIN object's authValue: HKDF-SHA256(PIN, pinInfo).
// The PIN itself never reaches the TPM; the TPM's dictionary-attack
// protection is what makes a short PIN acceptable.
func pinAuth(pin []byte) []byte { return sym.Derive(pin, pinInfo) }

// PINPresence confirms presence by asking for a PIN and checking it with
// the TPM: Unseal of a separate sealed object (dictionary-attack
// protected) whose authValue is pinAuth(PIN). The TPM, not coffer, decides
// whether the PIN is right and counts wrong ones toward its lockout.
type PINPresence struct {
	open Opener
	dir  string
	ask  func(prompt string) ([]byte, error)
}

// NewPINPresence returns the PIN presence whose object handle lives in dir.
// ask shows prompt and returns the PIN typed (hw.ErrDenied or io.EOF if
// the user cancelled).
func NewPINPresence(open Opener, dir string, ask func(prompt string) ([]byte, error)) *PINPresence {
	return &PINPresence{open: open, dir: dir, ask: ask}
}

// EnrollPIN creates a new PIN object for pin and replaces the stored one.
// It consumes pin: pin is zeroed as soon as the object's auth is derived
// from it, and the auth right after the TPM call, so neither is held
// across the handle file's write.
func (p *PINPresence) EnrollPIN(pin []byte) error {
	defer secmem.Wipe(pin)
	if len(pin) == 0 {
		return errors.New("tpmhw: empty PIN")
	}
	// An all-zero PIN is never one a person typed: it is a wiped buffer
	// (agent residual r4, S1). Refused, so the PIN object is not replaced.
	zero := true
	for _, b := range pin {
		zero = zero && b == 0
	}
	if zero {
		return errors.New("tpmhw: the PIN is all zero bytes (a wiped buffer); not enrolled")
	}
	auth := pinAuth(pin)
	secmem.Wipe(pin)
	defer secmem.Wipe(auth)
	filler := make([]byte, 32) // the object's content is never used
	defer secmem.Wipe(filler)
	if _, err := rand.Read(filler); err != nil {
		return err
	}
	h, err := seal(p.open, filler, auth, false)
	secmem.Wipe(auth)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(p.dir, pinFile), encodeHandle(h))
}

// Confirm asks for the PIN and has the TPM check it. A wrong PIN is
// hw.ErrDenied; a TPM in lockout a *hw.LockoutError (whose message says how
// many minutes to wait), checked before asking so a locked-out TPM does not
// prompt; no enrolled PIN or an unusable PIN object hw.ErrUnavailable.
func (p *PINPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h, err := p.load()
	if err != nil {
		return err
	}
	tp, release, err := p.open()
	if err != nil {
		return fmt.Errorf("%w: %v", hw.ErrUnavailable, err)
	}
	st, err := tp.LockoutStatus()
	release()
	if err == nil && st.LockedOut() {
		return fmt.Errorf("presence PIN: %w", lockoutError(st, true))
	}
	pin, err := askPIN(ctx, p.ask, promptText(pr))
	if err != nil {
		return err
	}
	auth := pinAuth(pin)
	secmem.Wipe(pin)
	defer secmem.Wipe(auth)
	sec, err := unseal(p.open, h, auth)
	secmem.Wipe(sec)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, hw.ErrAuthFail):
		return fmt.Errorf("%w: wrong PIN", hw.ErrDenied)
	case errors.As(err, new(*hw.LockoutError)):
		return fmt.Errorf("presence PIN: %w", err)
	case errors.Is(err, hw.ErrHardwareGone):
		return fmt.Errorf("%w: the presence PIN object no longer exists on this TPM; enroll the PIN again (%w)", hw.ErrUnavailable, err)
	}
	return fmt.Errorf("%w: %v", hw.ErrUnavailable, err)
}

// load reads and strictly parses the stored PIN handle.
func (p *PINPresence) load() (sealedHandle, error) {
	f, err := os.Open(filepath.Join(p.dir, pinFile))
	if errors.Is(err, fs.ErrNotExist) {
		return sealedHandle{}, fmt.Errorf("%w: no presence PIN is enrolled", hw.ErrUnavailable)
	}
	if err != nil {
		return sealedHandle{}, fmt.Errorf("%w: %v", hw.ErrUnavailable, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, hw.MaxHandleLen+1))
	if err != nil {
		return sealedHandle{}, fmt.Errorf("%w: %v", hw.ErrUnavailable, err)
	}
	h, err := parseHandle(b, false)
	if err != nil {
		return sealedHandle{}, fmt.Errorf("%w: presence PIN file: %w", hw.ErrUnavailable, err)
	}
	return h, nil
}

// promptText is "coffer: <Reason> <Item> for <Requester>", each field
// cleaned with hw.CleanText (policy.Clean).
func promptText(pr hw.Prompt) string {
	pr = hw.SanitizePrompt(pr, hw.CleanText)
	s := "coffer: " + pr.Reason + " " + pr.Item
	if pr.Requester != "" {
		s += " for " + pr.Requester
	}
	return s
}

// askPIN runs ask under ctx. Cancelling, an empty PIN, io.EOF and
// hw.ErrDenied are refusals (an empty PIN never reaches the TPM, so it
// costs no dictionary-attack attempt); any other ask failure means no PIN
// can be asked for (hw.ErrUnavailable).
func askPIN(ctx context.Context, ask func(string) ([]byte, error), prompt string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type res struct {
		pin []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		pin, err := ask(prompt)
		ch <- res{pin, err}
	}()
	var r res
	select {
	case <-ctx.Done():
		go func() { secmem.Wipe((<-ch).pin) }()
		return nil, ctx.Err()
	case r = <-ch:
	}
	switch {
	case r.err == nil && len(r.pin) == 0:
		return nil, fmt.Errorf("%w: no PIN entered", hw.ErrDenied)
	case r.err == nil:
		return r.pin, nil
	case errors.Is(r.err, hw.ErrDenied), errors.Is(r.err, io.EOF):
		secmem.Wipe(r.pin)
		return nil, fmt.Errorf("%w: PIN entry cancelled", hw.ErrDenied)
	}
	secmem.Wipe(r.pin)
	return nil, fmt.Errorf("%w: asking for the PIN: %v", hw.ErrUnavailable, r.err)
}

// writeFileAtomic writes data to path (mode 0600) through a temporary file
// in the same directory and a rename.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".pin-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	// os.CreateTemp creates the file with mode 0600.
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
