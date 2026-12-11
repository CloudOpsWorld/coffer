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

// deviceKEK computes KEK = sym.KEK(hwSecret, Argon2id(pass, kdf)) for the
// device slot handle on be. kdf must already be validated.
func deviceKEK(be hw.Backend, handle, pass []byte, kdf kdfJSON, reason string) ([]byte, error) {
	hwSecret, err := be.Secret(handle, hw.Prompt{Item: "vault", Reason: reason})
	if err != nil {
		return nil, fmt.Errorf("vault: device secret: %w", err)
	}
	defer secmem.Wipe(hwSecret)
	passKey := sym.Passphrase(pass, sym.KDFParams{Memory: kdf.Memory, Time: kdf.Time, Threads: kdf.Threads, Salt: kdf.Salt})
	defer secmem.Wipe(passKey)
	return sym.KEK(hwSecret, passKey), nil
}

// newDeviceSlot enrolls be (if handle is nil), derives a KEK with fresh KDF
// parameters, and wraps vdk. It returns the slot, the KDF params and the KEK
// (caller owns and wipes the KEK). On error any handle it enrolled is deleted.
func newDeviceSlot(vaultID, vdk, pass []byte, be hw.Backend, reason string) (slot, kdfJSON, []byte, error) {
	handle, err := be.Enroll(vaultID)
	if err != nil {
		return slot{}, kdfJSON{}, nil, fmt.Errorf("vault: enroll device: %w", err)
	}
	p := newKDFParams()
	kdf := kdfJSON{Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: p.Salt}
	kek, err := deviceKEK(be, handle, pass, kdf, reason)
	if err != nil {
		be.Delete(handle)
		return slot{}, kdfJSON{}, nil, err
	}
	s := slot{Type: slotDevice, Backend: be.Name(), Strength: strengthString(be.Strength()), Handle: handle}
	if err := s.sealDevice(vaultID, kek, vdk); err != nil {
		secmem.Wipe(kek)
		be.Delete(handle)
		return slot{}, kdfJSON{}, nil, err
	}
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
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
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
	v.dirty = true
	return nil
}

// RemoveTransferSlots drops every transfer slot (persisted by the next Save).
func (v *Vault) RemoveTransferSlots() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.dropTransferSlots(func(*slot) bool { return true })
}

// pruneExpiredTransfers drops transfer slots that are no longer usable at t.
// Caller holds the lock.
func (v *Vault) pruneExpiredTransfers(t time.Time) {
	v.dropTransferSlots(func(s *slot) bool { return !s.usableKEMSlot(t) })
}

// dropTransferSlots removes the transfer slots for which drop is true,
// building a fresh slice (Snapshot copies may share the old backing array).
// Caller holds the lock.
func (v *Vault) dropTransferSlots(drop func(*slot) bool) {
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
}
