package vault

import (
	"bytes"
	"errors"
	"fmt"

	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// DeviceChange is a prepared move of the device slot to another backend
// (`coffer device upgrade`), made without holding the vault's lock: the
// current passphrase is checked against the current slot and the new
// backend's key is enrolled (which may show OS prompts). Apply it with
// ApplyDevice; always Discard it afterwards.
type DeviceChange struct {
	be         hw.Backend
	oldBackend string
	oldHandle  []byte
	handle     []byte
	kdf        kdfJSON
	kek        []byte
	applied    bool
	discarded  bool
}

// Discard wipes the prepared KEK and, unless the change was applied,
// deletes the device key enrolled for it. Safe to call more than once and
// on nil.
func (dc *DeviceChange) Discard() {
	if dc == nil || dc.discarded {
		return
	}
	dc.discarded = true
	secmem.Wipe(dc.kek)
	if !dc.applied && dc.handle != nil {
		_ = dc.be.Delete(dc.handle)
	}
}

// WipeKEK zeroes the prepared KEK only (CPU, no device call): for a lock
// that must not wait. Apply then fails closed (the vault is wiped first).
// Safe on nil.
func (dc *DeviceChange) WipeKEK() {
	if dc != nil {
		secmem.Wipe(dc.kek)
	}
}

// PrepareDevice checks pass against the current device slot
// (ErrWrongPassphrase if it does not unwrap the vault key) and enrolls a
// device key on be under pass with fresh KDF parameters. be must be another
// backend than the slot's. The vault must have been opened with its device
// slot (Open), so that its current backend is known.
func (v *Vault) PrepareDevice(pass []byte, be hw.Backend) (*DeviceChange, error) {
	return v.PrepareDeviceFrom(PlainPass(pass), be)
}

// PrepareDeviceFrom is PrepareDevice with the passphrase from src, taken
// once per key derivation (the check, then the new slot's), each after
// the vault's state was read and never across a device call or prompt.
func (v *Vault) PrepareDeviceFrom(src PassSource, be hw.Backend) (*DeviceChange, error) {
	cur, vaultID, err := v.verifyPassphrase(src, be)
	if err != nil {
		return nil, err
	}
	p := newKDFParams()
	dc := &DeviceChange{be: be, oldBackend: cur.Backend, oldHandle: cur.Handle,
		kdf: kdfJSON{Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: p.Salt}}
	if dc.handle, dc.kek, err = enrollKEK(be, vaultID, src, dc.kdf, "enroll device", v.alive); err != nil {
		return nil, err
	}
	return dc, nil
}

// beforeVerifyDevice (tests) runs in verifyPassphrase right before each
// liveness check (before the device call and before the derivation).
var beforeVerifyDevice func(*Vault)

// alive fails with ErrClosed once the vault was wiped (a lock): checked
// before every device call and key derivation made without v.mu, so a
// lock meanwhile stops them (no device or TPM attempt for a vault that is
// gone, no derivation on a request's secret after it). wiped, not dead():
// closed is v.mu's, and Close runs Wipe first.
func (v *Vault) alive() error {
	if v.Wiped() {
		return ErrClosed
	}
	return nil
}

// VerifyPassphrase checks pass against the current device slot
// (ErrWrongPassphrase if it does not unwrap the vault key; the slot's
// backend may prompt). Done without holding the vault's lock.
func (v *Vault) VerifyPassphrase(pass []byte) error {
	return v.VerifyPassphraseFrom(PlainPass(pass))
}

// VerifyPassphraseFrom is VerifyPassphrase with the passphrase from src,
// taken for the key derivation only: after the vault's state was read
// (never while waiting for v.mu) and never across a device call.
func (v *Vault) VerifyPassphraseFrom(src PassSource) error {
	_, _, err := v.verifyPassphrase(src, nil)
	return err
}

// verifyPassphrase checks the passphrase from src against the current
// device slot and returns a copy of the slot and the vault id. With be
// set, the slot must use another backend than be.
func (v *Vault) verifyPassphrase(src PassSource, be hw.Backend) (slot, []byte, error) {
	v.lock()
	if v.dead() {
		v.unlock()
		return slot{}, nil, ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds == nil || v.be == nil || v.be.Name() != ds.Backend {
		v.unlock()
		return slot{}, nil, errors.New("vault: no device backend for this vault; unlock it with its passphrase first")
	}
	cur := *ds
	cur.Handle, cur.Wrapped = bytes.Clone(ds.Handle), bytes.Clone(ds.Wrapped)
	oldBe, oldKDF := v.be, v.hdr.KDF
	oldKDF.Salt = bytes.Clone(oldKDF.Salt)
	vaultID := bytes.Clone(v.hdr.VaultID)
	v.unlock()

	if be != nil && be.Name() == cur.Backend {
		return slot{}, nil, fmt.Errorf("vault: the device slot already uses the %s backend", be.Name())
	}
	// The current passphrase must unwrap the vault key through the current
	// slot: a device upgrade wraps the vault key under this passphrase, so
	// it must not double as an unchecked passphrase change.
	kek, err := deviceKEK(oldBe, cur.Handle, src, oldKDF, "verify passphrase", func() error {
		if beforeVerifyDevice != nil {
			beforeVerifyDevice(v)
		}
		return v.alive()
	})
	if err != nil {
		return slot{}, nil, err
	}
	vdk, err := cur.openDevice(vaultID, kek)
	secmem.Wipe(kek)
	secmem.Wipe(vdk)
	if err != nil {
		return slot{}, nil, err
	}
	return cur, vaultID, nil
}

// ApplyDevice installs a prepared device change in memory (persisted by
// Save, a structural save). The previous device key is deleted from its
// backend after the next successful Save. It fails with ErrSlotChanged,
// applying nothing, if the device slot changed since PrepareDevice.
func (v *Vault) ApplyDevice(dc *DeviceChange) error {
	var del *pendingDelete
	defer func() { deleteNow(del) }() // last: after both locks are released
	v.lock()
	defer v.unlock()
	if dc == nil || dc.applied || dc.discarded {
		return errors.New("vault: device change already used")
	}
	if v.dead() {
		return ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds == nil || v.be == nil || ds.Backend != dc.oldBackend || v.be.Name() != dc.oldBackend ||
		!bytes.Equal(ds.Handle, dc.oldHandle) {
		return ErrSlotChanged
	}
	ns := slot{Type: slotDevice, Backend: dc.be.Name(), Strength: strengthString(dc.be.Strength()), Handle: dc.handle}
	if err := ns.sealDevice(v.hdr.VaultID, dc.kek, v.vdk); err != nil {
		return err
	}
	del = v.retireLocked(ds) // v.be is still the old backend
	*ds = ns
	v.hdr.KDF = dc.kdf
	v.be = dc.be
	v.unsaved = &pendingDelete{be: dc.be, handle: dc.handle}
	v.setKEK(dc.kek)
	v.dirty, v.structural = true, true
	dc.applied = true
	return nil
}
