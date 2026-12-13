package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

// BackupMagic starts every backup container; SignBackup signs nothing else.
const BackupMagic = "COFFERBAK\x00"

var (
	// ErrUnsaved is returned by Snapshot when the vault has in-memory
	// changes that are not on disk yet: save first, so that a backup labelled
	// generation N holds exactly what generation N holds on disk.
	ErrUnsaved = errors.New("vault: unsaved changes; save before backing up")
	// ErrVaultKnownHere is returned by Restore (non-force) when a vault file
	// already exists at the destination (R20: with one machine counter there
	// is no per-vault record any more). The error also matches fs.ErrExist.
	// Use RestoreForce to replace that file.
	ErrVaultKnownHere = errors.New("vault: a vault already exists at the restore destination; restore over it with force")
)

// Path returns the file path the vault was opened from or written to.
func (v *Vault) Path() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.path
}

// Generation returns the generation of the vault as last read or saved.
func (v *Vault) Generation() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.hdr.Generation
}

// BackupSigningPublic returns the public half of the backup-signing key
// (header backup_sign_pub).
func (v *Vault) BackupSigningPublic() ed25519.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(ed25519.PublicKey(v.hdr.BackupSignPub))
}

// BackupSnapshot is one consistent export of a vault for a backup.
type BackupSnapshot struct {
	Data       []byte // a complete vault file with only the recovery slot
	VaultID    []byte
	Generation uint64
	ItemCount  int
	SignPub    ed25519.PublicKey // backup_sign_pub in Data's header
}

// Snapshot exports the vault (refusing with ErrUnsaved if it has unsaved
// in-memory changes, so the export equals the file on disk) as a vault file without device
// or transfer slots. The header is re-encoded without them and the body is
// re-sealed under the VDK with the new header bytes as AAD, so the export
// opens with the recovery key only. The live vault is not modified.
func (v *Vault) Snapshot() (BackupSnapshot, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	data, h, err := v.exportLocked(func(s *slot) bool { return s.Type == slotRecovery }, false)
	if err != nil {
		return BackupSnapshot{}, err
	}
	return BackupSnapshot{
		Data:       data,
		VaultID:    slices.Clone(h.VaultID),
		Generation: h.Generation,
		ItemCount:  len(v.items),
		SignPub:    slices.Clone(ed25519.PublicKey(h.BackupSignPub)),
	}, nil
}

// exportLocked (v.mu held) re-encodes the saved vault with only the slots
// keep accepts and re-seals the body under the VDK with the new header bytes
// as AAD. With noLogKeys the body carries a fresh throw-away audit-log key
// and no retired ones instead of this vault's. It refuses with ErrUnsaved
// if the vault has unsaved changes.
func (v *Vault) exportLocked(keep func(*slot) bool, noLogKeys bool) ([]byte, header, error) {
	if v.closed {
		return nil, header{}, ErrClosed
	}
	if v.dirty {
		return nil, header{}, ErrUnsaved
	}
	h := v.hdr
	h.Slots = nil // fresh slice: never touch v.hdr.Slots' backing array
	for i := range v.hdr.Slots {
		if keep(&v.hdr.Slots[i]) {
			h.Slots = append(h.Slots, v.hdr.Slots[i])
		}
	}
	if !noLogKeys {
		data, err := v.encodeHeader(&h, h.Generation)
		if err != nil {
			return nil, header{}, err
		}
		return data, h, nil
	}
	hb, err := json.Marshal(&h)
	if err != nil {
		return nil, header{}, err
	}
	lk := make([]byte, 32)
	defer secmem.Wipe(lk)
	if _, err := rand.Read(lk); err != nil {
		return nil, header{}, err
	}
	data, err := v.encodeBody(hb, h.VaultID, h.Generation, lk, nil)
	if err != nil {
		return nil, header{}, err
	}
	return data, h, nil
}

// ExportForTransfer exports the saved vault for device transfer: a vault
// file holding only the recovery slot and the transfer slots, with the body
// re-sealed for that header. It carries no device slot, so the file cannot
// be attacked through this machine's (possibly passphrase-only) device
// slot: opening it needs the transfer private key (or the recovery key).
// It carries none of this vault's audit-log keys, only a throw-away one:
// the new machine starts its own log (StartNewLog), and whoever opens the
// file must not gain the power to forge this machine's log (audit finding
// A-10). Backups (Snapshot) keep them. Refuses with ErrUnsaved if the vault
// has unsaved changes.
func (v *Vault) ExportForTransfer() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	data, _, err := v.exportLocked(func(s *slot) bool { return s.Type == slotRecovery || s.Type == slotTransfer }, true)
	return data, err
}

// SignBackup signs msg with the backup-signing key (unsealed from the body
// for the duration of the call only). msg must be a backup container
// (starting with BackupMagic), so the key cannot be used to sign anything
// else. It must never be exposed over IPC (agent socket or similar): it is
// for the in-process backup writer only.
func (v *Vault) SignBackup(msg []byte) ([]byte, error) {
	if !bytes.HasPrefix(msg, []byte(BackupMagic)) {
		return nil, errors.New("vault: SignBackup only signs backup containers")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, ErrClosed
	}
	sk, err := openUnder(v.vdk, infoBackupSign, v.backupSignSealed, v.hdr.VaultID)
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		secmem.Wipe(sk)
		return nil, formatErr("backup signing key")
	}
	defer secmem.Wipe(sk)
	return ed25519.Sign(ed25519.PrivateKey(sk), msg), nil
}

// FileInfo is what can be read from a vault file without any key.
type FileInfo struct {
	VaultID       []byte
	Generation    uint64
	BackupSignPub ed25519.PublicKey
	SlotTypes     []string // in header order: "device", "recovery", "transfer"
	// The device slot's backend and handle ("", nil if none); like
	// everything here, not authenticated.
	DeviceBackend string
	DeviceHandle  []byte
}

// InspectFile validates a vault file's layout and header (nothing is
// decrypted, so the header is not yet authenticated) and describes it.
func InspectFile(b []byte) (FileInfo, error) {
	h, _, _, err := parseFile(b)
	if err != nil {
		return FileInfo{}, err
	}
	fi := FileInfo{
		VaultID:       slices.Clone(h.VaultID),
		Generation:    h.Generation,
		BackupSignPub: slices.Clone(ed25519.PublicKey(h.BackupSignPub)),
	}
	for _, s := range h.Slots {
		fi.SlotTypes = append(fi.SlotTypes, s.Type)
	}
	if ds := h.deviceSlot(); ds != nil {
		fi.DeviceBackend, fi.DeviceHandle = ds.Backend, slices.Clone(ds.Handle)
	}
	return fi, nil
}

// openExport parses an exported vault (recovery slot only), unwraps the VDK
// with rk and decrypts the body. The rollback counter is not consulted; ctr
// is only stored on the result for later Saves.
func openExport(data []byte, rk *recovery.Key, path string, ctr hw.Counter) (*Vault, *slot, error) {
	h, hb, sealed, err := parseFile(data)
	if err != nil {
		return nil, nil, err
	}
	for i := range h.Slots {
		if h.Slots[i].Type != slotRecovery {
			return nil, nil, formatErr("backup contains a device or transfer slot")
		}
	}
	rs := h.recoverySlot()
	vdk, err := rs.openKEM(h.VaultID, rk.KEM())
	if err != nil {
		return nil, nil, ErrNoSlot
	}
	v, err := decryptBody(path, h, hb, sealed, vdk, ctr)
	if err != nil {
		return nil, nil, err
	}
	rsCopy := *rs
	return v, &rsCopy, nil
}

// CheckedBackup describes an exported vault that decrypted completely.
type CheckedBackup struct {
	VaultID    []byte
	Generation uint64
	ItemCount  int
}

// CheckBackup opens an exported vault in memory with the recovery key and
// decrypts every secret field (a full test restore without touching disk,
// a device backend or the rollback counter). A v1 backup is migrated in
// memory as on open, which opens every v1 item secret.
func CheckBackup(data []byte, rk *recovery.Key) (CheckedBackup, error) {
	v, _, err := openExport(data, rk, "", nil)
	if err != nil {
		return CheckedBackup{}, err
	}
	defer v.Close()
	for i := range v.items {
		it := &v.items[i]
		for j := range it.Fields {
			if it.Fields[j].Level != LevelSecret {
				continue
			}
			s, err := openField(v.vdk, v.hdr.VaultID, it, &it.Fields[j])
			if err != nil {
				return CheckedBackup{}, err
			}
			secmem.Wipe(s)
		}
	}
	return CheckedBackup{VaultID: slices.Clone(v.hdr.VaultID), Generation: v.hdr.Generation, ItemCount: len(v.items)}, nil
}

// Restore writes the exported vault data to dest with a new device slot for
// be/pass and the backup's recovery slot. If dest exists it returns
// ErrVaultKnownHere (also matching fs.ErrExist; use RestoreForce).
// Restoring is an explicit, user-driven rollback, so the backup's own
// header counter (from whichever machine wrote it) is ignored: the file is
// written at generation backupGen+1 (display only) and machine counter c+1,
// then the counter is incremented (R20: no jumps). Any other vault file
// this machine's counter guarded is one step behind afterwards and refused.
//
// On any failure nothing is left behind: no dest, no lock file created by
// this call, no enrolled device key (if incrementing the counter fails, the
// just-written dest is removed again).
func Restore(backupVaultBytes []byte, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	return restore(backupVaultBytes, rk, dest, pass, be, ctr, false)
}

// RestoreForce is Restore without the ErrVaultKnownHere refusal: it
// atomically replaces dest (normally the original vault, which it
// supersedes). The replaced file's device key is deleted (best effort)
// only if that file is an authentic copy of the same vault (same vault id
// and its body opens under the restored VDK) and its device slot belongs to
// be; anything else is left alone. If incrementing the counter fails after the
// replacement, the error is returned and the complete restored file is left
// in place (the old one is gone; opening the restored file catches the
// counter up, as it is exactly one step ahead), with its device key kept.
func RestoreForce(backupVaultBytes []byte, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	return restore(backupVaultBytes, rk, dest, pass, be, ctr, true)
}

// oldDeviceHandle returns the device handle of the vault file at dest if it
// is an authentic copy of v's vault on backend be, else nil.
func (v *Vault) oldDeviceHandle(dest string, be hw.Backend) []byte {
	b, err := os.ReadFile(dest)
	if err != nil {
		return nil
	}
	h, hb, sealed, err := parseFile(b)
	if err != nil || !bytes.Equal(h.VaultID, v.hdr.VaultID) {
		return nil
	}
	pt, err := openUnder(v.vdk, infoBody, sealed, hb) // authenticates the header
	if err != nil {
		return nil
	}
	secmem.Wipe(pt)
	ds := h.deviceSlot()
	if ds == nil || ds.Backend != be.Name() {
		return nil
	}
	return slices.Clone(ds.Handle)
}

func restore(data []byte, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter, force bool) (*Vault, error) {
	v, rs, err := openExport(data, rk, dest, ctr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			v.Close()
		}
	}()
	id := v.hdr.VaultID
	if !force {
		if _, err := os.Lstat(dest); err == nil {
			return nil, knownHere(dest)
		}
	}
	// store.Lock creates dest+".lock"; remove it on failure if we created it.
	// (Registered before unlock, so it runs after unlock.)
	lockPath := dest + ".lock"
	_, lerr := os.Lstat(lockPath)
	createdLock := os.IsNotExist(lerr)
	defer func() {
		if !ok && createdLock {
			os.Remove(lockPath)
		}
	}()
	unlock, err := store.Lock(dest)
	if err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	var oldHandle []byte
	if _, err := os.Lstat(dest); err == nil {
		if !force {
			return nil, knownHere(dest)
		}
		oldHandle = v.oldDeviceHandle(dest, be)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	gen := v.hdr.Generation + 1
	// The device key first (it may prompt, and the prompt may be
	// cancelled), the counter after it (final-review I2): a cancelled
	// enrollment then sets up no counter, so the vault at dest, if any,
	// still opens as before.
	dev, kdf, kek, err := newDeviceSlot(id, v.vdk, pass, be, "restore vault")
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(kek)
	ctr, err = prepareRestoreCounter(v, ctr, force)
	if err != nil {
		be.Delete(dev.Handle)
		return nil, err
	}
	v.ctr = ctr
	c, err := ctr.Read()
	if err != nil {
		be.Delete(dev.Handle)
		return nil, fmt.Errorf("vault: read counter: %w", err)
	}
	v.setKEK(kek)
	v.be = be
	v.hdr.KDF = kdf
	v.hdr.Slots = []slot{dev, *rs}
	v.hdr.CounterMove = "" // a move recorded in the backup is not this machine's
	out, err := v.encodeAt(gen, c+1)
	if err == nil {
		if force {
			err = store.WriteAtomic(dest, out)
		} else {
			err = writeNew(dest, out)
		}
	}
	if err != nil {
		be.Delete(dev.Handle)
		return nil, err
	}
	v.setWritten(gen, c+1)
	// The file just written holds everything (a v1 backup's items are
	// written migrated, at a counter checkpoint): nothing is unsaved.
	v.dirty, v.structural = false, false
	if err := increment(ctr, c+1); err != nil {
		if !force {
			os.Remove(dest)
			be.Delete(dev.Handle)
		}
		return nil, err
	}
	if oldHandle != nil && !bytes.Equal(oldHandle, dev.Handle) {
		_ = be.Delete(oldHandle)
	}
	ok = true
	return v, nil
}

// prepareRestoreCounter sets up the counter a restore writes under. Only a
// forced restore (the recovery key, an explicit replacement of the vault)
// may replace this machine's counter store when it cannot be read
// (hw.ReplaceableCounter: its DPAPI key lost, the file or Keychain item
// replaced; final-review C1): the store is moved aside, never deleted,
// and a new one with a new id is set up, so every file guarded by the old
// store is refused from then on. A readable store is always reused.
func prepareRestoreCounter(v *Vault, ctr hw.Counter, force bool) (hw.Counter, error) {
	pc, err := hw.PrepareCounter(ctr)
	if err == nil {
		return pc, nil
	}
	rc, ok := ctr.(hw.ReplaceableCounter)
	if !force || !ok || !errors.Is(err, hw.ErrHardwareGone) {
		return nil, fmt.Errorf("vault: set up the rollback counter: %w", err)
	}
	aside, rerr := rc.ReplaceStore()
	if rerr != nil {
		return nil, fmt.Errorf("vault: set up the rollback counter: %w; moving the unreadable counter aside failed: %v", err, rerr)
	}
	v.counterAside = aside
	if pc, err = hw.PrepareCounter(ctr); err != nil {
		return nil, fmt.Errorf("vault: set up a new rollback counter (the unreadable one was moved to %s): %w", aside, err)
	}
	return pc, nil
}

// CounterReplaced says where a forced restore moved this machine's
// unreadable counter store ("" if it did not).
func (v *Vault) CounterReplaced() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.counterAside
}

// knownHere is the non-force restore refusal for an existing dest.
func knownHere(dest string) error {
	return fmt.Errorf("%w: %s: %w", ErrVaultKnownHere, dest, fs.ErrExist)
}
