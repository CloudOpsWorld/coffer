package vault

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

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

// Snapshot exports the in-memory state (which equals the file on disk when
// the vault was freshly opened or just saved) as a vault file without device
// or transfer slots. The header is re-encoded without them and the body is
// re-sealed under the VDK with the new header bytes as AAD, so the export
// opens with the recovery key only. The live vault is not modified.
func (v *Vault) Snapshot() (BackupSnapshot, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return BackupSnapshot{}, ErrClosed
	}
	h := v.hdr
	h.Slots = nil // fresh slice: never touch v.hdr.Slots' backing array
	for _, s := range v.hdr.Slots {
		if s.Type == slotRecovery {
			h.Slots = append(h.Slots, s)
		}
	}
	data, err := v.encodeHeader(&h, h.Generation)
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

// ExportForBackup returns Snapshot().Data, or nil if the vault is closed or
// the export failed.
func (v *Vault) ExportForBackup() []byte {
	s, err := v.Snapshot()
	if err != nil {
		return nil
	}
	return s.Data
}

// SignBackup signs msg with the backup-signing key (unsealed from the body
// for the duration of the call only).
func (v *Vault) SignBackup(msg []byte) ([]byte, error) {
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
// decrypts every item secret (a full test restore without touching disk,
// a device backend or the rollback counter).
func CheckBackup(data []byte, rk *recovery.Key) (CheckedBackup, error) {
	v, _, err := openExport(data, rk, "", nil)
	if err != nil {
		return CheckedBackup{}, err
	}
	defer v.Close()
	for i := range v.items {
		s, err := openItem(v.vdk, v.hdr.VaultID, &v.items[i])
		if err != nil {
			return CheckedBackup{}, err
		}
		secmem.Wipe(s)
	}
	return CheckedBackup{VaultID: slices.Clone(v.hdr.VaultID), Generation: v.hdr.Generation, ItemCount: len(v.items)}, nil
}

// Restore writes the exported vault data to dest (which must not exist:
// otherwise an error wrapping fs.ErrExist) with a new device slot for
// be/pass and the backup's recovery slot. Restoring is an explicit,
// user-driven rollback, so it bypasses the rollback check for the backup's
// own generation: the restored file is written at generation
// max(backupGen, counter)+1 and the counter is advanced to it. Any other copy
// of the same vault (same vault id) on this machine is then older than the
// counter and refused by Open.
//
// A wrong recovery key or a damaged export fails before anything is
// enrolled or written. Restore never leaves a partial dest behind.
func Restore(backupVaultBytes []byte, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	return restore(backupVaultBytes, rk, dest, pass, be, ctr, false)
}

// RestoreForce is Restore that atomically replaces an existing dest. If the
// replaced file was a vault whose device slot belongs to be, its device key
// is deleted afterwards (best effort). If advancing the counter fails after
// the replacement, the error is returned and the complete restored file is
// left in place (the old one is already gone; opening the restored file
// catches the counter up).
func RestoreForce(backupVaultBytes []byte, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	return restore(backupVaultBytes, rk, dest, pass, be, ctr, true)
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
	unlock, err := store.Lock(dest)
	if err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	var oldDev *slot
	if _, err := os.Lstat(dest); err == nil {
		if !force {
			return nil, fmt.Errorf("vault: %s: %w", dest, fs.ErrExist)
		}
		if b, err := os.ReadFile(dest); err == nil {
			if h, _, _, err := parseFile(b); err == nil {
				oldDev = h.deviceSlot()
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	id := v.hdr.VaultID
	c, err := ctr.Read(id)
	if err != nil {
		return nil, fmt.Errorf("vault: read counter: %w", err)
	}
	gen := max(v.hdr.Generation, c) + 1
	dev, kdf, kek, err := newDeviceSlot(id, v.vdk, pass, be, "restore vault")
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(kek)
	v.setKEK(kek)
	v.be = be
	v.hdr.KDF = kdf
	v.hdr.Slots = []slot{dev, *rs}
	out, err := v.encodeWith(gen, gen)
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
	v.hdr.Generation = gen
	if err := ctr.Advance(id, gen); err != nil {
		if !force {
			os.Remove(dest)
			be.Delete(dev.Handle)
		}
		return nil, fmt.Errorf("vault: advance counter: %w", err)
	}
	if oldDev != nil && oldDev.Backend == be.Name() && !bytes.Equal(oldDev.Handle, dev.Handle) {
		_ = be.Delete(oldDev.Handle)
	}
	ok = true
	return v, nil
}
