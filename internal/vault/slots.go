package vault

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"coffer/internal/crypto/recovery"
	"coffer/internal/crypto/sym"
	"coffer/internal/crypto/xwing"
	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// now is the clock used for transfer-slot expiry (overridable in tests).
var now = time.Now

func appendLP(b, field []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
	return append(b, field...)
}

// slotAAD binds a wrapped VDK to its vault and to every other field of its
// slot, so slot fields cannot be edited or moved between vaults. (The whole
// header cannot be the AAD because it contains the slot itself; the rest of
// the header is authenticated by the body AAD.)
func slotAAD(vaultID []byte, s *slot) []byte {
	var exp []byte
	if s.Expires != nil {
		exp = binary.BigEndian.AppendUint64(nil, uint64(s.Expires.Unix()))
	}
	b := []byte("coffer slot aad v1")
	for _, f := range [][]byte{vaultID, []byte(s.Type), []byte(s.Backend), []byte(s.Strength), s.Handle, exp} {
		b = appendLP(b, f)
	}
	return b
}

func strengthString(s hw.Strength) string {
	switch s {
	case hw.StrengthHardware:
		return strengthHardware
	case hw.StrengthSoftware:
		return strengthSoftware
	}
	return strengthNone
}

// infoTPMAuth derives an AuthBackend's authValue from the Argon2id output.
const infoTPMAuth = "coffer tpm auth v1"

// checkHandle bounds a device-slot handle (unauthenticated header data)
// before any backend sees it.
func checkHandle(h []byte) error {
	if len(h) > hw.MaxHandleLen {
		return fmt.Errorf("%w: device-slot handle is %d bytes (limit %d)", ErrFormat, len(h), hw.MaxHandleLen)
	}
	return nil
}

func passKeyFor(pass []byte, kdf kdfJSON) []byte {
	return sym.Passphrase(pass, sym.KDFParams{Memory: kdf.Memory, Time: kdf.Time, Threads: kdf.Threads, Salt: kdf.Salt})
}

// devicePrompt is the (sanitised) prompt a backend may show.
func devicePrompt(reason string) hw.Prompt {
	return hw.SanitizePrompt(hw.Prompt{Item: "vault", Reason: reason}, hw.CleanText)
}

// enrollDevice creates the device key on be: for an hw.AuthBackend an
// object whose authValue is HKDF(passKey, infoTPMAuth). A handle over
// hw.MaxHandleLen is deleted and refused (Open would refuse the file).
func enrollDevice(be hw.Backend, vaultID, passKey []byte) ([]byte, error) {
	var h []byte
	var err error
	if ab, ok := be.(hw.AuthBackend); ok {
		auth := sym.Derive(passKey, infoTPMAuth)
		h, err = ab.EnrollAuth(vaultID, auth)
		secmem.Wipe(auth)
	} else {
		h, err = be.Enroll(vaultID)
	}
	if err != nil {
		return nil, fmt.Errorf("vault: enroll device: %w", err)
	}
	if len(h) > hw.MaxHandleLen {
		_ = be.Delete(h)
		return nil, fmt.Errorf("vault: enroll device: backend %q returned a %d-byte handle (limit %d)", be.Name(), len(h), hw.MaxHandleLen)
	}
	return h, nil
}

// deviceSecret returns the device's hw_secret for handle (the caller wipes
// it). An hw.AuthBackend gets auth = HKDF(passKey, infoTPMAuth) instead of
// a plain Secret call, and its auth failure is a wrong passphrase.
func deviceSecret(be hw.Backend, handle, passKey []byte, reason string) ([]byte, error) {
	if err := checkHandle(handle); err != nil {
		return nil, err
	}
	var sec []byte
	var err error
	if ab, ok := be.(hw.AuthBackend); ok {
		auth := sym.Derive(passKey, infoTPMAuth)
		sec, err = ab.SecretAuth(handle, auth, devicePrompt(reason))
		secmem.Wipe(auth)
	} else {
		sec, err = be.Secret(handle, devicePrompt(reason))
	}
	if errors.Is(err, hw.ErrAuthFail) {
		return nil, ErrWrongPassphrase
	}
	if err != nil {
		return nil, fmt.Errorf("vault: device secret: %w", err)
	}
	return sec, nil
}

// deviceKEK computes KEK = sym.KEK(hwSecret, Argon2id(pass, kdf)) for the
// device slot handle on be. kdf must already be validated.
//
// The passphrase (src) is taken for the key derivation only, never across
// a device call (ruling r4f): a plain backend, which may prompt (Windows
// Hello, the Secure Enclave), is asked first and the passphrase taken
// after; an hw.AuthBackend (a TPM: no prompt), whose auth derives from
// it, after the derivation, with only the derived key held across that
// call. alive (optional) runs right before the device call and before the
// derivation; its error stops both.
func deviceKEK(be hw.Backend, handle []byte, src PassSource, kdf kdfJSON, reason string, alive func() error) ([]byte, error) {
	var passKey, hwSecret []byte
	defer func() { secmem.Wipe(passKey); secmem.Wipe(hwSecret) }()
	var err error
	if isAuth(be) {
		if passKey, err = derivePassKey(src, kdf, alive); err != nil {
			return nil, err
		}
		if err := call(alive); err != nil {
			return nil, err
		}
		if hwSecret, err = deviceSecret(be, handle, passKey, reason); err != nil {
			return nil, err
		}
	} else {
		if err := call(alive); err != nil {
			return nil, err
		}
		if hwSecret, err = deviceSecret(be, handle, nil, reason); err != nil {
			return nil, err
		}
		if passKey, err = derivePassKey(src, kdf, alive); err != nil {
			return nil, err
		}
	}
	return sym.KEK(hwSecret, passKey), nil
}

// enrollKEK creates a device key on be and derives its KEK under kdf; the
// passphrase is taken as in deviceKEK (never across a device call). On
// error any handle it enrolled is deleted.
func enrollKEK(be hw.Backend, vaultID []byte, src PassSource, kdf kdfJSON, reason string, alive func() error) (handle, kek []byte, err error) {
	var passKey, hwSecret []byte
	defer func() { secmem.Wipe(passKey); secmem.Wipe(hwSecret) }()
	defer func() {
		if err != nil && handle != nil {
			_ = be.Delete(handle)
			handle = nil
		}
	}()
	if isAuth(be) {
		if passKey, err = derivePassKey(src, kdf, alive); err != nil {
			return nil, nil, err
		}
	}
	if err = call(alive); err != nil {
		return nil, nil, err
	}
	if handle, err = enrollDevice(be, vaultID, passKey); err != nil {
		return nil, nil, err
	}
	if err = call(alive); err != nil {
		return handle, nil, err
	}
	if hwSecret, err = deviceSecret(be, handle, passKey, reason); err != nil {
		return handle, nil, err
	}
	if !isAuth(be) {
		if passKey, err = derivePassKey(src, kdf, alive); err != nil {
			return handle, nil, err
		}
	}
	return handle, sym.KEK(hwSecret, passKey), nil
}

// derivePassKey runs the passphrase KDF in one step of src (the copy lives
// for the derivation only), after alive.
func derivePassKey(src PassSource, kdf kdfJSON, alive func() error) (passKey []byte, err error) {
	serr := src(func(pass []byte) error {
		if err := call(alive); err != nil {
			return err
		}
		passKey = passKeyFor(pass, kdf)
		return nil
	})
	if serr != nil {
		secmem.Wipe(passKey)
		return nil, serr
	}
	return passKey, nil
}

func isAuth(be hw.Backend) bool {
	_, ok := be.(hw.AuthBackend)
	return ok
}

func call(f func() error) error {
	if f == nil {
		return nil
	}
	return f()
}

// newDeviceSlot enrolls be, derives a KEK with fresh KDF parameters, and
// wraps vdk. It returns the slot, the KDF params and the KEK (caller owns
// and wipes the KEK). On error any handle it enrolled is deleted.
func newDeviceSlot(vaultID, vdk, pass []byte, be hw.Backend, reason string) (slot, kdfJSON, []byte, error) {
	s, kdf, kek, err := enrollSlot(vaultID, pass, be, reason)
	if err != nil {
		return slot{}, kdfJSON{}, nil, err
	}
	if err := s.sealDevice(vaultID, kek, vdk); err != nil {
		secmem.Wipe(kek)
		be.Delete(s.Handle)
		return slot{}, kdfJSON{}, nil, err
	}
	return s, kdf, kek, nil
}

// enrollSlot is newDeviceSlot without the VDK: the KDF and the device
// backend calls, which never run under v.sec; the caller seals the VDK
// (sealDevice) and on failure wipes kek and deletes the handle.
func enrollSlot(vaultID, pass []byte, be hw.Backend, reason string) (slot, kdfJSON, []byte, error) {
	p := newKDFParams()
	kdf := kdfJSON{Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: p.Salt}
	handle, kek, err := enrollKEK(be, vaultID, PlainPass(pass), kdf, reason, nil)
	if err != nil {
		return slot{}, kdfJSON{}, nil, err
	}
	s := slot{Type: slotDevice, Backend: be.Name(), Strength: strengthString(be.Strength()), Handle: handle}
	return s, kdf, kek, nil
}

func (s *slot) sealDevice(vaultID, kek, vdk []byte) error {
	w, err := sym.Seal(kek, vdk, slotAAD(vaultID, s))
	if err != nil {
		return err
	}
	s.Wrapped = w
	return nil
}

// openDevice unwraps the VDK; a GCM failure means wrong passphrase/device.
func (s *slot) openDevice(vaultID, kek []byte) ([]byte, error) {
	vdk, err := sym.Open(kek, s.Wrapped, slotAAD(vaultID, s))
	if errors.Is(err, sym.ErrAuth) {
		return nil, ErrWrongPassphrase
	}
	return vdk, err
}

func newKEMSlot(typ string, vaultID, pub, vdk []byte, expires *time.Time) (slot, error) {
	s := slot{Type: typ, Expires: expires}
	w, err := recovery.Wrap(pub, vdk, slotAAD(vaultID, &s))
	if err != nil {
		return slot{}, err
	}
	s.Wrapped = w
	return s, nil
}

// usableKEMSlot reports whether a KEM private key may be tried on s.
func (s *slot) usableKEMSlot(t time.Time) bool {
	switch s.Type {
	case slotRecovery:
		return true
	case slotTransfer:
		return s.Expires != nil && t.Before(*s.Expires)
	}
	return false
}

func (s *slot) openKEM(vaultID []byte, priv *xwing.PrivateKey) ([]byte, error) {
	return recovery.Unwrap(priv, s.Wrapped, slotAAD(vaultID, s))
}

func (h *header) deviceSlot() *slot {
	for i := range h.Slots {
		if h.Slots[i].Type == slotDevice {
			return &h.Slots[i]
		}
	}
	return nil
}

func (h *header) recoverySlot() *slot {
	for i := range h.Slots {
		if h.Slots[i].Type == slotRecovery {
			return &h.Slots[i]
		}
	}
	return nil
}

// AddTransferSlot wraps the VDK to an ephemeral X-Wing transfer public key
// (device-to-device enrollment), valid until expires (stored to the second
// and bound into the slot's AAD). It is persisted by the next Save; once
// expired (even if added so) it is ignored by OpenWithKEM and dropped by
// the next Save.
func (v *Vault) AddTransferSlot(pub []byte, expires time.Time) error {
	if len(pub) != xwing.PublicKeySize {
		return errors.New("vault: transfer public key has the wrong length")
	}
	return v.addTransferSlot(pub, expires)
}

func (v *Vault) addTransferSlot(pub []byte, expires time.Time) error {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return ErrClosed
	}
	if len(v.hdr.Slots) >= maxSlots {
		return errors.New("vault: too many slots")
	}
	exp := expires.UTC().Truncate(time.Second)
	s, err := newKEMSlot(slotTransfer, v.hdr.VaultID, pub, v.vdk, &exp)
	if err != nil {
		return err
	}
	v.hdr.Slots = append(v.hdr.Slots, s)
	v.dirty, v.structural = true, true
	return nil
}

// RemoveTransferSlots drops every transfer slot (persisted by the next Save).
func (v *Vault) RemoveTransferSlots() {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return
	}
	if v.dropTransferSlots(func(*slot) bool { return true }) {
		v.structural = true
	}
}

// pruneExpiredTransfers drops transfer slots that are no longer usable at t
// (not a structural change: an expired slot is useless either way). Caller
// holds the lock.
func (v *Vault) pruneExpiredTransfers(t time.Time) {
	v.dropTransferSlots(func(s *slot) bool { return !s.usableKEMSlot(t) })
}

// dropTransferSlots removes the transfer slots for which drop is true,
// building a fresh slice (Snapshot copies may share the old backing array).
// It reports whether any slot was dropped. Caller holds the lock.
func (v *Vault) dropTransferSlots(drop func(*slot) bool) bool {
	var keep []slot
	changed := false
	for i := range v.hdr.Slots {
		s := &v.hdr.Slots[i]
		if s.Type == slotTransfer && drop(s) {
			changed = true
			continue
		}
		keep = append(keep, *s)
	}
	if changed {
		v.hdr.Slots = keep
		v.dirty = true
	}
	return changed
}
