// Package tpmhw is the OS-neutral TPM 2.0 core behind coffer's TPM
// backends: the passphrase-authorized sealed device secret
// (hw.AuthBackend), the NV rollback counter (hw.Counter) and the
// TPM-checked presence PIN (hw.Presence). It works on any *tpm2.TPM; the
// per-OS packages (internal/hw/linuxhw) only open the device, name the
// backend and wire prompts.
//
// Every authorized command on a sealed object runs in one salted HMAC
// session with parameter encryption (tpm2.StartSaltedSession), so neither
// an authValue nor a sealed secret crosses the TPM bus in clear.
package tpmhw

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/tpm2"
)

// Opener gives a TPM for one operation and a release function the caller
// runs when the operation is done.
type Opener func() (tp *tpm2.TPM, release func(), err error)

// Fixed is an Opener over a TPM the caller owns (and closes). Operations
// through any Fixed opener on the same TPM run one at a time (the TPM's
// own LockOps): a full CreatePrimary/session/Load/Unseal sequence holds
// several transient objects, and interleaving two could exhaust the TPM's
// object slots (TPM_RC_OBJECT_MEMORY, which is not retried). The lock is
// the TPM's, not a process-wide table's, so a per-operation TPM is
// collected once its operation is done (audit D-05).
func Fixed(tp *tpm2.TPM) Opener {
	return func() (*tpm2.TPM, func(), error) {
		return tp, tp.LockOps(), nil
	}
}

// OpenDevice is an Opener that opens the OS TPM (/dev/tpmrm0, Windows TBS)
// for each operation and closes it afterwards, so a backend built on it
// holds no transport between calls (hw.Lookup's backends have no Close).
// The OS resource manager flushes anything a closed connection left
// loaded.
func OpenDevice() (*tpm2.TPM, func(), error) {
	tr, err := tpm2.OpenDevice()
	if err != nil {
		return nil, nil, err
	}
	tp := tpm2.New(tr)
	return tp, func() { _ = tp.Close() }, nil
}

// Device is a TPM-sealed device secret: 32 random bytes in a sealed data
// object under coffer's primary storage key (owner hierarchy, empty owner
// auth), PCR-free, whose authValue is the auth the vault derives from the
// passphrase. The object is dictionary-attack protected, so wrong
// passphrases count toward the TPM's lockout (intended: it rate-limits
// guessing). Nothing is stored in the TPM: the object's blobs live in the
// handle, and the primary is re-created from its template on each use.
type Device struct {
	name string
	open Opener
	noDA bool // test-only: create and accept noDA objects (real-hardware tests)
}

// NewDevice returns the device backend under name (the hw.Backend name the
// per-OS package registers).
func NewDevice(name string, open Opener) *Device { return &Device{name: name, open: open} }

// newDeviceNoDA is NewDevice for objects outside dictionary-attack
// protection, so that a real-hardware test cannot count toward the chip-wide
// lockout even through a bug. Never used in production.
func newDeviceNoDA(name string, open Opener) *Device {
	return &Device{name: name, open: open, noDA: true}
}

func (d *Device) Name() string          { return d.name }
func (d *Device) Strength() hw.Strength { return hw.StrengthHardware }

// errNeedsAuth: the TPM backend is an hw.AuthBackend; the vault must use
// EnrollAuth/SecretAuth.
var errNeedsAuth = errors.New("tpmhw: the TPM device object needs a passphrase-derived authValue (use EnrollAuth/SecretAuth)")

func (d *Device) Enroll([]byte) ([]byte, error)            { return nil, errNeedsAuth }
func (d *Device) Secret([]byte, hw.Prompt) ([]byte, error) { return nil, errNeedsAuth }

// Delete checks the handle and otherwise does nothing: the object exists
// only as the blobs in the handle, which the vault drops with the slot.
func (d *Device) Delete(handle []byte) error {
	_, err := parseHandle(handle, d.noDA)
	return err
}

// EnrollAuth creates the sealed device secret with authValue auth and
// returns its handle. vaultID is not bound into the object: the vault binds
// the secret to itself through the KEK derivation.
func (d *Device) EnrollAuth(vaultID, auth []byte) ([]byte, error) {
	if err := checkAuth(auth); err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	defer secmem.Wipe(secret)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	h, err := seal(d.open, secret, auth, d.noDA)
	if err != nil {
		return nil, err
	}
	return encodeHandle(h), nil
}

// SecretAuth loads the object in handle and unseals it with auth. A wrong
// auth gives an error wrapping hw.ErrAuthFail; a TPM in lockout a
// *hw.LockoutError; an object whose primary no longer exists (TPM cleared)
// hw.ErrHardwareGone. The caller wipes the result.
func (d *Device) SecretAuth(handle, auth []byte, _ hw.Prompt) ([]byte, error) {
	h, err := parseHandle(handle, d.noDA)
	if err != nil {
		return nil, err
	}
	if err := checkAuth(auth); err != nil {
		return nil, err
	}
	sec, err := unseal(d.open, h, auth)
	if err != nil {
		return nil, err
	}
	if len(sec) != 32 {
		secmem.Wipe(sec)
		return nil, fmt.Errorf("tpmhw: device object holds %d bytes, want 32", len(sec))
	}
	return sec, nil
}

func checkAuth(auth []byte) error {
	if len(auth) == 0 || len(auth) > 32 {
		return fmt.Errorf("tpmhw: authValue of %d bytes: want 1..32", len(auth))
	}
	return nil
}

// ErrOwnerAuth: the TPM's owner hierarchy has an authorization value, so
// coffer (which uses the empty owner auth) cannot create its primary key.
var ErrOwnerAuth = errors.New("tpmhw: the TPM owner hierarchy has a password set; coffer needs the empty owner authorization")

// primary creates coffer's primary storage key and a salted session on it.
// done flushes both.
func primary(tp *tpm2.TPM) (srk tpm2.Handle, srkName []byte, s *tpm2.HMACSession, done func(), err error) {
	srk, srkPub, err := tp.CreatePrimaryECC(tpm2.RHOwner, nil)
	if err != nil {
		var rc *tpm2.RCError
		if errors.As(err, &rc) && rc.IsAuthFail() {
			return 0, nil, nil, nil, fmt.Errorf("%w (%v)", ErrOwnerAuth, err)
		}
		return 0, nil, nil, nil, fmt.Errorf("tpmhw: create primary: %w", err)
	}
	s, err = tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		_ = tp.FlushContext(srk)
		return 0, nil, nil, nil, fmt.Errorf("tpmhw: start session: %w", err)
	}
	return srk, srkPub.Name(), s, func() {
		_ = tp.CloseSession(s)
		_ = tp.FlushContext(srk)
	}, nil
}

// seal creates a sealed object holding secret with authValue auth.
func seal(open Opener, secret, auth []byte, noDA bool) (sealedHandle, error) {
	tp, release, err := open()
	if err != nil {
		return sealedHandle{}, err
	}
	defer release()
	srk, srkName, s, done, err := primary(tp)
	if err != nil {
		return sealedHandle{}, err
	}
	defer done()
	priv, pub, err := tp.CreateSealed(srk, secret, auth, noDA, s.WithAuth(nil))
	if err != nil {
		return sealedHandle{}, fmt.Errorf("tpmhw: create sealed object: %w", err)
	}
	h := sealedHandle{srkName: srkName, priv: priv, pub: pub}
	// What we store must be what we accept.
	if err := checkSealedPublic(pub, noDA); err != nil {
		return sealedHandle{}, fmt.Errorf("tpmhw: the TPM returned an unexpected public area: %w", err)
	}
	if len(priv) == 0 || len(priv) > maxBlob || len(pub.Bytes()) > maxBlob {
		return sealedHandle{}, errors.New("tpmhw: the TPM returned oversized object blobs")
	}
	return h, nil
}

// unseal loads h under coffer's primary and unseals it with auth.
func unseal(open Opener, h sealedHandle, auth []byte) ([]byte, error) {
	tp, release, err := open()
	if err != nil {
		return nil, err
	}
	defer release()
	srk, srkName, s, done, err := primary(tp)
	if err != nil {
		return nil, err
	}
	defer done()
	if string(srkName) != string(h.srkName) {
		return nil, fmt.Errorf("%w (the TPM's storage primary key changed: the TPM was cleared or replaced)", hw.ErrHardwareGone)
	}
	obj, err := tp.Load(srk, h.priv, h.pub, s.WithAuth(nil))
	if err != nil {
		if isObjectGone(err) {
			return nil, fmt.Errorf("%w (%v)", hw.ErrHardwareGone, err)
		}
		return nil, fmt.Errorf("tpmhw: load sealed object: %w", err)
	}
	defer func() { _ = tp.FlushContext(obj) }()
	sec, err := tp.Unseal(obj, s.WithAuth(auth))
	if err != nil {
		return nil, mapUnsealErr(err, tp.LockoutStatus)
	}
	return sec, nil
}

// TPM_RC format-one error numbers (TCG Part 2 §6.6.3).
const (
	rcFmt1      = 0x080
	rcHandle    = 0x08B
	rcIntegrity = 0x09F
)

// isObjectGone: Load refused the object because its parent or its blobs no
// longer fit this TPM: TPM_RC_HANDLE (parent missing) or TPM_RC_INTEGRITY
// (the private blob's integrity key, derived from the storage seed,
// changed: the TPM was cleared), at any handle/parameter position.
func isObjectGone(err error) bool {
	var rc *tpm2.RCError
	if !errors.As(err, &rc) || rc.Code&0xFFFFF000 != 0 || rc.Code&rcFmt1 == 0 {
		return false
	}
	base := rcFmt1 | rc.Code&0x3F
	return base == rcHandle || base == rcIntegrity
}

// mapUnsealErr maps an Unseal failure: wrong auth (TPM_RC_AUTH_FAIL /
// BAD_AUTH) to hw.ErrAuthFail, TPM_RC_LOCKOUT to *hw.LockoutError with the
// wait read from status.
func mapUnsealErr(err error, status func() (tpm2.LockoutStatus, error)) error {
	var rc *tpm2.RCError
	if !errors.As(err, &rc) {
		return fmt.Errorf("tpmhw: unseal: %w", err)
	}
	switch {
	case rc.IsAuthFail():
		return fmt.Errorf("%w (%v)", hw.ErrAuthFail, err)
	case rc.IsLockout():
		return lockoutFrom(status)
	}
	return fmt.Errorf("tpmhw: unseal: %w", err)
}

// lockoutFrom describes a TPM_RC_LOCKOUT from the TPM's status; the
// error wraps a *hw.LockoutError whose RetryAfter is one lockout interval
// (after which one more attempt is allowed), 0 if unknown or if no wait
// helps.
func lockoutFrom(status func() (tpm2.LockoutStatus, error)) error {
	st, err := status()
	return lockoutError(st, err == nil)
}

// lockoutError describes a dictionary-attack lockout (audit D-08). The
// counter is chip-wide: wrong presence PINs, wrong vault passphrases (the
// device object is DA-protected) and other TPM users' failures all count,
// so the text never blames one of them. known is false if st could not be
// read.
func lockoutError(st tpm2.LockoutStatus, known bool) error {
	le := &hw.LockoutError{}
	const what = "the TPM is in dictionary-attack lockout (wrong presence PINs and wrong vault passphrases on this TPM, " +
		"and other programs' failed TPM authorizations, all count toward it)"
	switch {
	case known && st.Permanent():
		return fmt.Errorf("the TPM's dictionary-attack protection allows no authorization attempts at all "+
			"(TPM_PT_MAX_AUTH_FAIL is 0); waiting does not help: a TPM administrator must change its "+
			"dictionary-attack parameters with the lockout authorization: %w", le)
	case known && st.Interval > 0:
		le.RetryAfter = st.Interval
		m := int64((le.RetryAfter + time.Minute - 1) / time.Minute)
		return fmt.Errorf("%s; wait %d min: %w", what, m, le)
	}
	return fmt.Errorf("%s; wait and try again later: %w", what, le)
}
