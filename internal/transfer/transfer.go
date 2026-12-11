// Package transfer implements device-to-device enrollment (spec §5,
// "moving to a new machine while the old one still works"):
//
//  1. New machine: NewRequest makes a short-lived X-Wing key pair from a
//     fresh seed, keeps the seed sealed on disk (pending-enroll) and shows
//     the public key as a code plus a short fingerprint.
//  2. Old machine (agent, after a presence confirmation): Approve adds a
//     transfer slot wrapping the VDK to that public key, valid 15 minutes.
//  3. The user copies the old machine's vault file across.
//  4. New machine: Complete opens the copy through the transfer slot, enrolls
//     this machine's device slot with a new passphrase, drops the transfer
//     slots and the old machine's device slot, and writes the result as this
//     machine's vault. The two vaults then drift apart (no sync).
//
// The recovery key is never needed.
package transfer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"coffer/internal/backup"
	"coffer/internal/crypto/sym"
	"coffer/internal/crypto/xwing"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// Lifetime is how long a request and its transfer slot stay valid.
const Lifetime = 15 * time.Minute

const (
	pendingName    = "pending-enroll"
	pendingKeyName = "pending-enroll.key"
	pendingInfo    = "coffer enroll v1"
	pendingAAD     = "coffer pending-enroll v1"
	codeVersion    = 1
	fingerprintLen = 8
)

var (
	// ErrExpired: the request (or its transfer slot) is older than Lifetime.
	ErrExpired = errors.New("transfer: the enrollment request has expired; run `coffer enroll-request` again")
	// ErrNoRequest: no pending request on this machine.
	ErrNoRequest = errors.New("transfer: no pending enrollment request on this machine; run `coffer enroll-request` first")
	// ErrBadCode: the enrollment code is malformed.
	ErrBadCode = errors.New("transfer: not a valid enrollment code")
	// ErrVaultExists: this machine already has a vault.
	ErrVaultExists = errors.New("transfer: a vault already exists on this machine")
	// ErrVaultMismatch: the file is not the vault whose fingerprint the user
	// confirmed (the one enroll-approve showed on the old machine).
	ErrVaultMismatch = errors.New("transfer: this file is NOT the vault approved on the old machine " +
		"(vault fingerprint mismatch); nothing was written")
)

// VaultFingerprint identifies a vault for the user to compare across
// machines: the backup-signing fingerprint (backup.Fingerprint of the
// header's backup_sign_pub), as shown by `coffer init` and `backup verify`.
// It is authenticated once the vault is open: the body's sealed signing key
// must match it, and only the real vault's owner has that key.
func VaultFingerprint(signPub ed25519.PublicKey) string { return backup.Fingerprint(signPub) }

// SameFingerprint compares two vault fingerprints, ignoring case, spaces and
// dashes (as typed by a user).
func SameFingerprint(a, b string) bool {
	norm := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n', '-', ':':
				return -1
			}
			return unicode.ToLower(r)
		}, strings.TrimSpace(s))
	}
	na := norm(a)
	return na != "" && na == norm(b)
}

// now is the clock for request expiry (overridable in tests).
var now = time.Now

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Request is a pending enrollment on the new machine. Wipe it when done.
type Request struct {
	seed    []byte // 32-byte X-Wing seed (secret)
	priv    *xwing.PrivateKey
	pub     []byte
	expires time.Time
}

func newFromSeed(seed []byte, expires time.Time) (*Request, error) {
	priv, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return &Request{seed: seed, priv: priv, pub: priv.Public(), expires: expires}, nil
}

// Encode returns the enrollment code: base32 (RFC 4648, no padding) of a
// version byte and the 1216-byte X-Wing public key. It is not secret.
func (r *Request) Encode() string {
	return b32.EncodeToString(append([]byte{codeVersion}, r.pub...))
}

// Fingerprint is shown on both machines: the first 8 base32 characters of
// SHA-256 of the public key.
func (r *Request) Fingerprint() string { return Fingerprint(r.pub) }

// Expires is when the request stops being accepted.
func (r *Request) Expires() time.Time { return r.expires }

// Wipe zeroes the seed. (The expanded key inside xwing.PrivateKey belongs
// to crypto/mlkem and crypto/ecdh and cannot be wiped from here.)
func (r *Request) Wipe() {
	if r != nil {
		secmem.Wipe(r.seed)
	}
}

// Fingerprint returns the short fingerprint of a transfer public key.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return b32.EncodeToString(sum[:])[:fingerprintLen]
}

// DecodeCode parses an enrollment code (whitespace, dashes and case are
// ignored), checks that it carries a usable X-Wing public key and returns
// the key and its fingerprint. All failures wrap ErrBadCode.
func DecodeCode(code string) (pub []byte, fingerprint string, err error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '-':
			return -1
		}
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, code)
	b, err := b32.DecodeString(clean)
	if err != nil || len(b) != 1+xwing.PublicKeySize || b[0] != codeVersion {
		return nil, "", ErrBadCode
	}
	pub = b[1:]
	ss, _, err := xwing.Encapsulate(pub) // validates the key encoding
	secmem.Wipe(ss)
	if err != nil {
		return nil, "", ErrBadCode
	}
	return pub, Fingerprint(pub), nil
}

func pendingPaths() (data, key string, err error) {
	d, err := store.Dir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(d, pendingName), filepath.Join(d, pendingKeyName), nil
}

func vaultExists() (string, bool, error) {
	vp, err := store.VaultPath()
	if err != nil {
		return "", false, err
	}
	if _, err := os.Lstat(vp); err == nil {
		return vp, true, nil
	} else if !os.IsNotExist(err) {
		return vp, false, err
	}
	return vp, false, nil
}

// NewRequest creates a fresh request valid for Lifetime and stores it in
// store.Dir(), replacing any earlier pending request. It refuses with
// ErrVaultExists if this machine already has a vault.
//
// The seed is sealed (AES-256-GCM) in pending-enroll under
// HKDF(file key, "coffer enroll v1"), where the file key is 32 random bytes
// in pending-enroll.key (0600). TODO(Plan 2): with a hardware backend, use
// the device's hw_secret instead of a key file next to the data.
func NewRequest() (*Request, error) {
	if _, ok, err := vaultExists(); err != nil {
		return nil, err
	} else if ok {
		return nil, ErrVaultExists
	}
	dataPath, keyPath, err := pendingPaths()
	if err != nil {
		return nil, err
	}
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	r, err := newFromSeed(seed, now().Add(Lifetime).Truncate(time.Second))
	if err != nil {
		secmem.Wipe(seed)
		return nil, err
	}
	fileKey := make([]byte, 32)
	defer secmem.Wipe(fileKey)
	if _, err := rand.Read(fileKey); err != nil {
		r.Wipe()
		return nil, err
	}
	pt := make([]byte, 0, len(seed)+8)
	pt = append(pt, seed...)
	pt = binary.BigEndian.AppendUint64(pt, uint64(r.expires.Unix()))
	defer secmem.Wipe(pt)
	k := sym.Derive(fileKey, pendingInfo)
	defer secmem.Wipe(k)
	sealed, err := sym.Seal(k, pt, []byte(pendingAAD))
	if err == nil {
		// Key first: a crash in between leaves a key that opens nothing.
		err = store.WriteAtomic(keyPath, fileKey)
	}
	if err == nil {
		err = store.WriteAtomic(dataPath, sealed)
	}
	if err != nil {
		r.Wipe()
		ClearPending()
		return nil, fmt.Errorf("transfer: store request: %w", err)
	}
	return r, nil
}

// LoadRequest reads the pending request. A missing request yields
// ErrNoRequest; an expired one is deleted and yields ErrExpired; a file that
// does not authenticate yields an error (nothing is deleted).
func LoadRequest() (*Request, error) {
	dataPath, keyPath, err := pendingPaths()
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(dataPath)
	if os.IsNotExist(err) {
		return nil, ErrNoRequest
	}
	if err != nil {
		return nil, err
	}
	fileKey, err := os.ReadFile(keyPath)
	if os.IsNotExist(err) {
		return nil, errors.New("transfer: the pending enrollment request's key file is missing; run `coffer enroll-request` again")
	}
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(fileKey)
	if len(fileKey) != 32 {
		return nil, errors.New("transfer: the pending enrollment request is corrupt; run `coffer enroll-request` again")
	}
	k := sym.Derive(fileKey, pendingInfo)
	defer secmem.Wipe(k)
	pt, err := sym.Open(k, sealed, []byte(pendingAAD))
	if err != nil || len(pt) != xwing.SeedSize+8 {
		secmem.Wipe(pt)
		return nil, errors.New("transfer: the pending enrollment request is corrupt or was tampered with; run `coffer enroll-request` again")
	}
	expires := time.Unix(int64(binary.BigEndian.Uint64(pt[xwing.SeedSize:])), 0)
	if !now().Before(expires) {
		secmem.Wipe(pt)
		ClearPending()
		return nil, ErrExpired
	}
	seed := make([]byte, xwing.SeedSize)
	copy(seed, pt)
	secmem.Wipe(pt)
	r, err := newFromSeed(seed, expires)
	if err != nil {
		secmem.Wipe(seed)
		return nil, err
	}
	return r, nil
}

// ClearPending wipes (overwrites with zeros) and deletes the pending request
// files. Missing files are not an error.
func ClearPending() error {
	dataPath, keyPath, err := pendingPaths()
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range []string{dataPath, keyPath} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			// Best effort: overwrite in place before unlinking.
			if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
				f.Write(make([]byte, fi.Size()))
				f.Sync()
				f.Close()
			}
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Approve adds a transfer slot for the request encoded as code to the
// unlocked vault v, valid until at+Lifetime, and returns the request's
// fingerprint. The caller confirms user presence (showing the fingerprint)
// BEFORE calling Approve, then saves and audits.
func Approve(v *vault.Vault, code string, at time.Time) (fingerprint string, err error) {
	pub, fp, err := DecodeCode(code)
	if err != nil {
		return "", err
	}
	if err := v.AddTransferSlot(pub, at.Add(Lifetime)); err != nil {
		return "", err
	}
	return fp, nil
}

// Complete finishes the transfer on the new machine: it opens the vault file
// at path through a transfer slot for req (unexpired by this machine's
// clock; the recovery slot is never tried), checks that the opened vault's
// authenticated fingerprint (VaultFingerprint) is vaultFP, the one the user
// read on the old machine (else ErrVaultMismatch: the request code is
// public, so anyone could hand over a vault of their own wrapped to it),
// enrolls a device slot for be/newPass, removes every transfer slot
// and the old machine's device slot (dropped only: its key lives on the old
// machine and is never deleted from here), and writes the result to
// store.VaultPath(), which must not exist. This machine's rollback counter
// starts at the copied file's generation, then advances with the write.
//
// It does not clear the pending request (the caller does, on success) and
// does not touch the audit log.
func Complete(path string, req *Request, vaultFP string, newPass []byte, be hw.Backend, ctr hw.Counter) (*vault.Vault, error) {
	if !now().Before(req.expires) {
		return nil, ErrExpired
	}
	dest, ok, err := vaultExists()
	if err != nil {
		return nil, err
	}
	if ok {
		return nil, fmt.Errorf("%w (%s)", ErrVaultExists, dest)
	}
	v, err := vault.OpenWithTransferKey(path, req.priv, ctr)
	if err != nil {
		if errors.Is(err, vault.ErrNoSlot) {
			return nil, fmt.Errorf("%w: the file has no unexpired transfer slot for this request "+
				"(approve this request on the old machine and copy the vault file it names, not a backup)", err)
		}
		return nil, err
	}
	if !SameFingerprint(VaultFingerprint(v.BackupSigningPublic()), vaultFP) {
		v.Close()
		return nil, ErrVaultMismatch
	}
	if err := v.EnrollDevice(newPass, be); err != nil {
		v.Close()
		return nil, err
	}
	v.RemoveTransferSlots()
	if err := v.SaveNew(dest); err != nil {
		v.Close()
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w (%s)", ErrVaultExists, dest)
		}
		return nil, err
	}
	return v, nil
}
