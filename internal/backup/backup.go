// Package backup writes, verifies and restores signed coffer backups.
//
// Backup file layout (extension .cofferbak; lengths big-endian):
//
//	"COFFERBAK\x00" | u8 version=1 | u32 manifestLen | manifestJSON |
//	u32 vaultLen | vaultBytes | ed25519Signature(64)
//
// The signature is by the vault's backup-signing key (derived from the
// recovery key; public half in the vault header as backup_sign_pub) over every
// byte before it. manifestJSON is
//
//	{"created":"<UTC RFC 3339>","vault_id":"<hex>","generation":N,
//	 "item_count":N,"sha256":"<hex SHA-256 of vaultBytes>"}
//
// vaultBytes is a complete vault file holding only the recovery slot (device
// and transfer slots stripped, body re-sealed for the new header), so it can
// only be opened with the recovery key. item_count is taken from the vault
// when the backup is written.
package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// Ext is the conventional backup file extension.
const Ext = ".cofferbak"

const (
	magic            = vault.BackupMagic
	containerVersion = 1
	prefixLen        = len(magic) + 1
	maxManifestLen   = 64 << 10
	maxVaultLen      = math.MaxUint32 // the u32 vault length field
)

var (
	// ErrFormat: not a coffer backup, malformed, or internally inconsistent.
	ErrFormat = errors.New("backup: malformed or inconsistent backup file")
	// ErrSignature: the signature does not verify under the key used, or the
	// embedded vault names a different backup-signing key.
	ErrSignature = errors.New("backup: signature verification failed")
	// ErrExists: the restore destination already exists.
	ErrExists = errors.New("backup: destination already exists")
	// ErrVaultKnownHere: non-force restore onto an existing vault file (see
	// vault.ErrVaultKnownHere; such errors also match ErrExists); restore
	// over it with RestoreForce.
	ErrVaultKnownHere = vault.ErrVaultKnownHere
)

// Manifest describes a backup. Fingerprint is not stored in the file: it is
// the first 16 hex characters of SHA-256 of the public key the signature was
// verified with, for comparison with the one printed next to the recovery key.
type Manifest struct {
	Created     time.Time `json:"created"`
	VaultID     string    `json:"vault_id"`
	Generation  uint64    `json:"generation"`
	ItemCount   int       `json:"item_count"`
	SHA256      string    `json:"sha256"`
	Fingerprint string    `json:"-"`
}

// Fingerprint returns the first 16 hex characters of SHA-256(pub).
func Fingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:])[:16]
}

func formatErr(why string) error { return fmt.Errorf("%w: %s", ErrFormat, why) }

// Write writes a signed backup of v to out, replacing out atomically if it
// exists. v must have no unsaved changes (vault.ErrUnsaved), and out must
// not be the vault file itself.
func Write(v *vault.Vault, out string) error {
	if samePath(out, v.Path()) {
		return errors.New("backup: output path is the vault file itself")
	}
	snap, err := v.Snapshot()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(snap.Data)
	mb, err := json.Marshal(&Manifest{
		Created:    time.Now().UTC().Truncate(time.Second),
		VaultID:    hex.EncodeToString(snap.VaultID),
		Generation: snap.Generation,
		ItemCount:  snap.ItemCount,
		SHA256:     hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return err
	}
	// The container's u32 length fields: Read refuses a manifest over
	// maxManifestLen, and a vault over maxVaultLen would be framed truncated.
	if len(mb) > maxManifestLen {
		return fmt.Errorf("backup: manifest of %d bytes over the limit", len(mb))
	}
	if len(snap.Data) > maxVaultLen {
		return fmt.Errorf("backup: vault of %d bytes is too large to back up", len(snap.Data))
	}
	msg := make([]byte, 0, prefixLen+8+len(mb)+len(snap.Data)+ed25519.SignatureSize)
	msg = append(msg, magic...)
	msg = append(msg, containerVersion)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(mb)))
	msg = append(msg, mb...)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(snap.Data)))
	msg = append(msg, snap.Data...)
	sig, err := v.SignBackup(msg)
	if err != nil {
		return err
	}
	// The key could have been rotated between Snapshot and SignBackup.
	if !ed25519.Verify(snap.SignPub, msg, sig) {
		return errors.New("backup: vault changed during backup; retry")
	}
	return store.WriteAtomic(out, append(msg, sig...))
}

// samePath reports whether a and b name the same file: the same existing
// file, or the same cleaned absolute path (case-insensitively, which at worst
// over-refuses on case-sensitive file systems).
func samePath(a, b string) bool {
	if sa, err := os.Stat(a); err == nil {
		if sb, err := os.Stat(b); err == nil && os.SameFile(sa, sb) {
			return true
		}
	}
	aa, err1 := filepath.Abs(a)
	ab, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && strings.EqualFold(aa, ab)
}

type parsed struct {
	man   Manifest
	vault []byte
	info  vault.FileInfo
}

// split checks the container framing and returns its parts.
func split(b []byte) (manifest, vb, signed, sig []byte, err error) {
	if len(b) < prefixLen+8+ed25519.SignatureSize || string(b[:len(magic)]) != magic {
		return nil, nil, nil, nil, formatErr("not a coffer backup")
	}
	if b[len(magic)] != containerVersion {
		return nil, nil, nil, nil, formatErr("unsupported backup version")
	}
	body := uint64(len(b) - ed25519.SignatureSize)
	ml := uint64(binary.BigEndian.Uint32(b[prefixLen:]))
	if ml == 0 || ml > maxManifestLen || uint64(prefixLen)+4+ml+4 > body {
		return nil, nil, nil, nil, formatErr("bad manifest length")
	}
	vStart := uint64(prefixLen) + 4 + ml + 4
	vl := uint64(binary.BigEndian.Uint32(b[vStart-4:]))
	if vl == 0 || vStart+vl != body {
		return nil, nil, nil, nil, formatErr("bad vault length")
	}
	return b[prefixLen+4 : prefixLen+4+int(ml)], b[vStart:body], b[:body], b[body:], nil
}

// verify checks the backup at path against pub (nil: the embedded key).
func verify(path string, pub ed25519.PublicKey) (*parsed, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	mb, vb, signed, sig, err := split(b)
	if err != nil {
		return nil, err
	}
	fi, err := vault.InspectFile(vb)
	if err != nil {
		return nil, formatErr("embedded vault: " + err.Error())
	}
	if pub == nil {
		pub = fi.BackupSignPub
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, signed, sig) {
		return nil, ErrSignature
	}
	if !bytes.Equal(fi.BackupSignPub, pub) {
		return nil, fmt.Errorf("%w: embedded vault names a different backup-signing key", ErrSignature)
	}
	p := &parsed{vault: vb, info: fi}
	d := json.NewDecoder(bytes.NewReader(mb))
	d.DisallowUnknownFields()
	if err := d.Decode(&p.man); err != nil {
		return nil, formatErr("manifest: " + err.Error())
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, formatErr("manifest: trailing data")
	}
	sum := sha256.Sum256(vb)
	switch {
	case p.man.SHA256 != hex.EncodeToString(sum[:]):
		return nil, formatErr("sha256 mismatch")
	case p.man.VaultID != hex.EncodeToString(fi.VaultID):
		return nil, formatErr("vault id mismatch")
	case p.man.Generation != fi.Generation:
		return nil, formatErr("generation mismatch")
	case p.man.ItemCount < 0 || p.man.Created.IsZero():
		return nil, formatErr("manifest fields")
	case !slices.Equal(fi.SlotTypes, []string{"recovery"}):
		return nil, formatErr("embedded vault must hold only the recovery slot")
	}
	p.man.Created = p.man.Created.UTC()
	p.man.Fingerprint = Fingerprint(pub)
	return p, nil
}

// Verify checks the signature, the hash and the manifest of the backup at
// path without any secret. With expectedPub nil the backup_sign_pub of the
// embedded vault is used: that proves integrity only, and the caller must
// show Manifest.Fingerprint for comparison with the one printed alongside the
// recovery key.
func Verify(path string, expectedPub ed25519.PublicKey) (Manifest, error) {
	p, err := verify(path, expectedPub)
	if err != nil {
		return Manifest{}, err
	}
	return p.man, nil
}

// signingPub derives the backup-signing public key from the recovery key.
func signingPub(rk *recovery.Key) ed25519.PublicKey {
	sk := rk.SigningKey()
	defer secmem.Wipe(sk)
	return slices.Clone(sk.Public().(ed25519.PublicKey))
}

// deep is Verify against the recovery key's signing key plus an in-memory
// open of the embedded vault that decrypts every item.
func deep(path string, rk *recovery.Key) (*parsed, error) {
	p, err := verify(path, signingPub(rk))
	if err != nil {
		return nil, err
	}
	cb, err := vault.CheckBackup(p.vault, rk)
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(cb.VaultID) != p.man.VaultID || cb.Generation != p.man.Generation ||
		cb.ItemCount != p.man.ItemCount {
		return nil, formatErr("manifest does not match the decrypted vault")
	}
	return p, nil
}

// VerifyDeep is a full test restore in memory: Verify against the signing key
// derived from rk, then open the embedded vault with rk, decrypt every item
// and check vault id, generation and item count against the manifest.
// Nothing is written and the rollback counter is not used.
func VerifyDeep(path string, rk *recovery.Key) (Manifest, error) {
	p, err := deep(path, rk)
	if err != nil {
		return Manifest{}, err
	}
	return p.man, nil
}

// Restore deep-verifies the backup at path (as VerifyDeep) and restores it
// to dest with a new device slot for be/pass, returning the restored vault
// and the backup's manifest (so the caller can show the generation delta and
// prompt for recovery-key rotation). If dest exists it refuses with an error
// matching both ErrVaultKnownHere and ErrExists (R20); see vault.Restore for
// generation and counter handling. On failure nothing is written or
// enrolled.
func Restore(path string, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*vault.Vault, Manifest, error) {
	return restore(path, rk, dest, pass, be, ctr, false)
}

// RestoreForce is Restore that supersedes this machine's copy of the vault,
// atomically replacing dest (normally the original vault path); see
// vault.RestoreForce.
func RestoreForce(path string, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter) (*vault.Vault, Manifest, error) {
	return restore(path, rk, dest, pass, be, ctr, true)
}

func restore(path string, rk *recovery.Key, dest string, pass []byte, be hw.Backend, ctr hw.Counter, force bool) (*vault.Vault, Manifest, error) {
	if !force {
		if _, err := os.Lstat(dest); err == nil {
			return nil, Manifest{}, fmt.Errorf("%w: %w: %s", ErrVaultKnownHere, ErrExists, dest)
		}
	}
	p, err := deep(path, rk)
	if err != nil {
		return nil, Manifest{}, err
	}
	var v *vault.Vault
	if force {
		v, err = vault.RestoreForce(p.vault, rk, dest, pass, be, ctr)
	} else {
		v, err = vault.Restore(p.vault, rk, dest, pass, be, ctr)
	}
	if errors.Is(err, ErrVaultKnownHere) {
		return nil, Manifest{}, fmt.Errorf("%w: %w: %s", ErrVaultKnownHere, ErrExists, dest)
	}
	if errors.Is(err, fs.ErrExist) {
		return nil, Manifest{}, fmt.Errorf("%w: %s", ErrExists, dest)
	}
	if err != nil {
		return nil, Manifest{}, err
	}
	return v, p.man, nil
}
