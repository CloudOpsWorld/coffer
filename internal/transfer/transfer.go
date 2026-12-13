// Package transfer implements device-to-device enrollment (spec §5,
// "moving to a new machine while the old one still works"):
//
//  1. New machine: NewRequest makes a short-lived X-Wing key pair from a
//     fresh seed, keeps the seed sealed on disk (pending-enroll) and shows
//     the public key as a code plus a short fingerprint.
//  2. Old machine (agent, after a presence confirmation): Approve adds a
//     transfer slot wrapping the VDK to that public key, valid 15 minutes.
//  3. The agent writes a transfer file (vault.ExportForTransfer: recovery
//     and transfer slots only, no device slot) that the user carries across.
//  4. New machine: Complete opens it through the transfer slot, enrolls
//     this machine's device slot with a new passphrase, drops the transfer
//     slots (and any device slot of an older-style copy), and writes the result as this
//     machine's vault. The two vaults then drift apart (no sync).
//
// The recovery key is never needed.
package transfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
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

// lockPending takes store.Lock on the pending request (pending-enroll.lock),
// so two enroll commands cannot interleave their writes and reads.
func lockPending() (unlock func(), dataPath, keyPath string, err error) {
	dataPath, keyPath, err = pendingPaths()
	if err != nil {
		return nil, "", "", err
	}
	unlock, err = store.Lock(dataPath)
	if err != nil {
		return nil, "", "", fmt.Errorf("transfer: %w", err)
	}
	return unlock, dataPath, keyPath, nil
}

// NewRequest is NewRequestWith(nil): the seed key is a file key.
func NewRequest() (*Request, error) { return NewRequestWith(nil) }

// NewRequestWith creates a fresh request valid for Lifetime and stores it
// in store.Dir(), replacing any earlier pending request (expired or not;
// its hardware key, if any, is deleted), under store.Lock on the pending
// files. It refuses with ErrVaultExists if this machine already has a
// vault.
//
// The seed is sealed (AES-256-GCM) in pending-enroll under
// HKDF(seed key, "coffer enroll v1"). With a hardware backend be
// (StrengthHardware) the seed key is be's device secret for a temporary
// key enrolled for the request (Enroll, or EnrollAuth with a random auth
// for an hw.AuthBackend), deleted on completion, expiry or replacement;
// pending-enroll.key then holds the key's backend, handle (and auth) plus
// the request's public fingerprint and expiry, so `coffer status` never
// needs the device (no prompt). Otherwise, as in Plan 1, the seed key is 32
// random bytes in pending-enroll.key (0600).
func NewRequestWith(be hw.Backend) (*Request, error) {
	if _, ok, err := vaultExists(); err != nil {
		return nil, err
	} else if ok {
		return nil, ErrVaultExists
	}
	unlock, dataPath, keyPath, err := lockPending()
	if err != nil {
		return nil, err
	}
	defer unlock()
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	r, err := newFromSeed(seed, now().Add(Lifetime).Truncate(time.Second))
	if err != nil {
		secmem.Wipe(seed)
		return nil, err
	}
	// The earlier request (and its hardware key) goes first.
	if err := clearFiles(be, dataPath, keyPath); err != nil {
		r.Wipe()
		return nil, fmt.Errorf("transfer: remove the earlier request: %w", err)
	}
	keyFile, seedKey, err := newSeedKey(be, r)
	if err != nil {
		r.Wipe()
		return nil, err
	}
	defer secmem.Wipe(seedKey)
	defer secmem.Wipe(keyFile)
	pt := make([]byte, 0, len(seed)+8)
	pt = append(pt, seed...)
	pt = binary.BigEndian.AppendUint64(pt, uint64(r.expires.Unix()))
	defer secmem.Wipe(pt)
	k := sym.Derive(seedKey, pendingInfo)
	defer secmem.Wipe(k)
	sealed, err := sym.Seal(k, pt, []byte(pendingAAD))
	keyWritten := false
	if err == nil {
		// Key first: a crash in between leaves a key that opens nothing
		// (and, hardware-sealed, names the device key to delete).
		err = store.WriteAtomic(keyPath, keyFile)
		keyWritten = err == nil
	}
	if err == nil {
		err = store.WriteAtomic(dataPath, sealed)
	}
	if err != nil {
		r.Wipe()
		cerr := clearFiles(be, dataPath, keyPath) // deletes a written hardware key
		if hk, ok := parseHWKey(keyFile); ok && !keyWritten {
			cerr = errors.Join(cerr, deleteHWKey(be, hk))
		}
		return nil, errors.Join(fmt.Errorf("transfer: store request: %w", err), cerr)
	}
	return r, nil
}

// hwKeyFile is pending-enroll.key for a hardware-sealed request. Only
// Backend/Handle/Auth matter for opening; Fingerprint and Expires are the
// request's public data for `coffer status` (not authenticated: shown, and
// an expired one removed, without asking the device).
type hwKeyFile struct {
	Backend     string `json:"backend"`
	Handle      []byte `json:"handle"`
	Auth        []byte `json:"auth,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Expires     int64  `json:"expires"`
}

func pendingPrompt() hw.Prompt {
	return hw.SanitizePrompt(hw.Prompt{Item: "pending enrollment request", Reason: "open"}, hw.CleanText)
}

// newSeedKey returns the content of pending-enroll.key and the seed key:
// a hardware-sealed key for a hardware be, else a 32-byte file key (both).
func newSeedKey(be hw.Backend, r *Request) (keyFile, seedKey []byte, err error) {
	if be == nil || be.Strength() != hw.StrengthHardware {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, nil, err
		}
		return k, bytes.Clone(k), nil
	}
	hk := hwKeyFile{Backend: be.Name(), Fingerprint: r.Fingerprint(), Expires: r.expires.Unix()}
	if ab, ok := be.(hw.AuthBackend); ok {
		hk.Auth = make([]byte, 32)
		if _, err := rand.Read(hk.Auth); err != nil {
			return nil, nil, err
		}
		hk.Handle, err = ab.EnrollAuth(hw.PendingEnrollKeyID(), hk.Auth)
	} else {
		// A backend that implements hw.RequestKeyDeleter keeps this key
		// apart from vault keys (for example under its own name).
		hk.Handle, err = be.Enroll(hw.PendingEnrollKeyID())
	}
	if err != nil {
		return nil, nil, fmt.Errorf("transfer: create the request's %s key: %w", be.Name(), err)
	}
	seedKey, err = hwSecret(be, hk)
	if err == nil {
		keyFile, err = json.Marshal(hk)
	}
	if err != nil {
		_ = deleteRequestKey(be, hk.Handle)
		secmem.Wipe(seedKey)
		return nil, nil, err
	}
	return keyFile, seedKey, nil
}

func hwSecret(be hw.Backend, hk hwKeyFile) ([]byte, error) {
	var sec []byte
	var err error
	if ab, ok := be.(hw.AuthBackend); ok {
		sec, err = ab.SecretAuth(hk.Handle, hk.Auth, pendingPrompt())
	} else {
		sec, err = be.Secret(hk.Handle, pendingPrompt())
	}
	if err != nil {
		return nil, fmt.Errorf("transfer: open the request's %s key: %w", be.Name(), err)
	}
	return sec, nil
}

// parseHWKey parses a hardware key file (a JSON object; a Plan 1 file key
// is 32 raw bytes).
func parseHWKey(b []byte) (hwKeyFile, bool) {
	var hk hwKeyFile
	if len(b) == 32 || len(b) == 0 || b[0] != '{' || len(b) > 2*hw.MaxHandleLen {
		return hk, false
	}
	if err := json.Unmarshal(b, &hk); err != nil || !vault.ValidBackendName(hk.Backend) || len(hk.Handle) == 0 ||
		len(hk.Handle) > hw.MaxHandleLen {
		return hk, false
	}
	return hk, true
}

// backendFor returns the backend named name: known (the caller's own
// selection) if it has that name, else hw.Lookup's.
func backendFor(known hw.Backend, name string) (hw.Backend, error) {
	if known != nil && known.Name() == name {
		return known, nil
	}
	d, err := store.Dir()
	if err != nil {
		return nil, err
	}
	return hw.Lookup(name, d)
}

// errVaultHandle: pending-enroll.key names the vault's own device key.
var errVaultHandle = errors.New("transfer: the pending enrollment request's key file names this machine's vault " +
	"device key (it was tampered with); that key was NOT deleted")

// keyIdentifier is implemented by backends whose keys outlive the process
// (Windows Hello, Secure Enclave, the fake): KeyID names the key handle
// refers to, the one Delete would delete. Different handle bytes can name
// the same key (another encoding, padding byte or ciphertext), so handles
// are compared by it, never by their bytes.
type keyIdentifier interface {
	KeyID(handle []byte) (string, error)
}

// deleteHWKey deletes a request's hardware key (its backend is resolved by
// name, preferring known; the backend checks the handle is one of
// coffer's). pending-enroll.key is not authenticated, and the request key
// is enrolled by the same backend as the vault's device key, so it refuses
// (audit finding A-02, fail closed) to delete a key that is, or might be,
// the device key of the vault at store.VaultPath(): see guardVaultKey. A
// backend that tells request keys apart (hw.RequestKeyDeleter: Windows
// Hello, Secure Enclave, the fake) then deletes only a request key, so a
// planted handle cannot name any other vault key of the user either.
func deleteHWKey(known hw.Backend, hk hwKeyFile) error {
	be, err := backendFor(known, hk.Backend)
	if err != nil {
		return fmt.Errorf("transfer: delete the request's %s key: %w", hk.Backend, err)
	}
	if err := guardVaultKey(be, hk); err != nil {
		return err
	}
	if err := deleteRequestKey(be, hk.Handle); err != nil {
		return fmt.Errorf("transfer: delete the request's %s key: %w", hk.Backend, err)
	}
	return nil
}

// deleteRequestKey deletes the request key handle names: with
// DeleteRequestKey when be implements hw.RequestKeyDeleter (it refuses
// every key that is not a request key), else with Delete.
func deleteRequestKey(be hw.Backend, handle []byte) error {
	if d, ok := be.(hw.RequestKeyDeleter); ok {
		return d.DeleteRequestKey(handle)
	}
	return be.Delete(handle)
}

// guardVaultKey returns an error if deleting hk.Handle on be could delete
// the device key of the vault at store.VaultPath(): the vault's device slot
// is on be and both handles name the same key (KeyID), or either handle
// cannot be identified, or the vault file exists but cannot be read or
// parsed. A backend without KeyID keeps no key beyond the handle itself
// (tpm2-linux's Delete only parses it; none): byte equality is then the
// identity.
func guardVaultKey(be hw.Backend, hk hwKeyFile) error {
	refuse := func(why string) error {
		return fmt.Errorf("transfer: the request's %s key was NOT deleted: %s", hk.Backend, why)
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(vp)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return refuse("the vault file cannot be read to check it is not the vault's key (" + err.Error() + ")")
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		return refuse("the vault file cannot be parsed to check it is not the vault's key")
	}
	if fi.DeviceBackend != be.Name() || len(fi.DeviceHandle) == 0 {
		return nil
	}
	ki, ok := be.(keyIdentifier)
	if !ok {
		if bytes.Equal(fi.DeviceHandle, hk.Handle) {
			return errVaultHandle
		}
		return nil
	}
	vid, err := ki.KeyID(fi.DeviceHandle)
	if err != nil {
		return refuse("the vault's device handle cannot be identified")
	}
	rid, err := ki.KeyID(hk.Handle)
	if err != nil {
		return refuse("its handle cannot be identified")
	}
	if vid == rid {
		return errVaultHandle
	}
	return nil
}

// LoadRequest reads the pending request (under store.Lock). A missing
// request yields ErrNoRequest; an expired one is wiped and deleted and
// yields ErrExpired (joined with any error from deleting it); a file that
// does not authenticate yields an error (nothing is deleted).
func LoadRequest() (*Request, error) { return LoadRequestWith(nil) }

// LoadRequestWith is LoadRequest, opening a hardware-sealed request with be
// when it is the request's backend (else the backend hw.Lookup names).
func LoadRequestWith(be hw.Backend) (*Request, error) {
	unlock, dataPath, keyPath, err := lockPending()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return loadLocked(be, dataPath, keyPath)
}

func loadLocked(known hw.Backend, dataPath, keyPath string) (*Request, error) {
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
	// A closure: fileKey is replaced by the hardware seed key below, which
	// must be wiped too (audit finding A-08).
	defer func() { secmem.Wipe(fileKey) }()
	if hk, ok := parseHWKey(fileKey); ok {
		// Expired: removed without asking the device.
		if !now().Before(time.Unix(hk.Expires, 0)) {
			return nil, expiredCleared(known, dataPath, keyPath)
		}
		be, err := backendFor(known, hk.Backend)
		if err != nil {
			return nil, err
		}
		sk, err := hwSecret(be, hk)
		if err != nil {
			return nil, err
		}
		secmem.Wipe(fileKey)
		fileKey = sk
	} else if len(fileKey) != 32 {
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
		return nil, expiredCleared(known, dataPath, keyPath)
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

// expiredCleared removes an expired request and returns ErrExpired (joined
// with any error from removing it).
func expiredCleared(be hw.Backend, dataPath, keyPath string) error {
	if cerr := clearFiles(be, dataPath, keyPath); cerr != nil {
		return errors.Join(ErrExpired, fmt.Errorf("transfer: removing the expired request failed: %w", cerr))
	}
	return ErrExpired
}

// PendingStatus reports the pending request without keeping its key: its
// fingerprint and expiry, or ErrNoRequest, or ErrExpired after removing an
// expired request (for `coffer status`).
func PendingStatus() (fingerprint string, expires time.Time, err error) {
	// No request: create no lock file.
	dataPath, _, err := pendingPaths()
	if err != nil {
		return "", time.Time{}, err
	}
	if _, err := os.Lstat(dataPath); os.IsNotExist(err) {
		return "", time.Time{}, ErrNoRequest
	}
	// A hardware-sealed request: its public data, no device prompt.
	unlock, dataPath, keyPath, err := lockPending()
	if err != nil {
		return "", time.Time{}, err
	}
	b, rerr := os.ReadFile(keyPath)
	if hk, ok := parseHWKey(b); rerr == nil && ok {
		defer unlock()
		exp := time.Unix(hk.Expires, 0)
		if !now().Before(exp) {
			return "", time.Time{}, expiredCleared(nil, dataPath, keyPath)
		}
		return hk.Fingerprint, exp, nil
	}
	unlock()
	r, err := LoadRequest()
	if err != nil {
		return "", time.Time{}, err
	}
	defer r.Wipe()
	return r.Fingerprint(), r.Expires(), nil
}

// ClearPending wipes (overwrites with zeros) and deletes the pending request
// files, under store.Lock. Missing files are not an error; every other
// failure (including of the overwrite) is returned.
func ClearPending() error { return ClearPendingWith(nil) }

// ClearPendingWith is ClearPending, deleting a hardware-sealed request's key
// with be when it is the request's backend (else hw.Lookup's).
func ClearPendingWith(be hw.Backend) error {
	unlock, dataPath, keyPath, err := lockPending()
	if err != nil {
		return err
	}
	defer unlock()
	return clearFiles(be, dataPath, keyPath)
}

func clearFiles(be hw.Backend, paths ...string) error {
	var errs []error
	// A hardware-sealed request's key goes with it.
	for _, p := range paths {
		if filepath.Base(p) != pendingKeyName {
			continue
		}
		if b, err := os.ReadFile(p); err == nil {
			if hk, ok := parseHWKey(b); ok {
				if err := deleteHWKey(be, hk); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	for _, p := range paths {
		if err := shredFile(p); err != nil && !os.IsNotExist(err) {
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

// Source describes the old machine's vault as adopted by Complete (all of
// it authenticated by the open through the transfer slot).
type Source struct {
	Gen     uint64 // generation of the copied file
	LogSeq  uint64 // the old machine's audit-log head (0, nil if none)
	LogMAC  []byte
	VaultFP string // VaultFingerprint, as confirmed by the user
}

// Complete finishes the transfer on the new machine:
//
//  1. checks the request is unexpired, that store.VaultPath() does not
//     exist, and that the file header's vault fingerprint is vaultFP (the
//     one the user read on the old machine);
//  2. opens the file through a transfer slot for req (unexpired by this
//     machine's clock; never the recovery slot; this machine's rollback
//     counter is not consulted, the file's counter being the old machine's)
//     and re-checks the now authenticated fingerprint (ErrVaultMismatch: the request code is public, so anyone
//     could hand over a vault of their own wrapped to it);
//  3. enrolls a device slot for be/newPass, removes every transfer slot and
//     the old machine's device slot (dropped only: its key lives on the old
//     machine and is never deleted from here), and starts a new audit-log
//     genesis (vault.StartNewLog);
//  4. calls beforeWrite (if not nil; e.g. to write the new log's first
//     entry and SetLogHead) - an error aborts with no vault written;
//  5. writes the vault to store.VaultPath() (SaveNew) at this machine's
//     counter c+1, then increments the counter (R20: no jump).
//
// On any error no vault file is written. It does not clear the pending
// request (the caller does, on success).
func Complete(path string, req *Request, vaultFP string, newPass []byte, be hw.Backend, ctr hw.Counter,
	beforeWrite func(*vault.Vault, Source) error) (*vault.Vault, Source, error) {
	if !now().Before(req.expires) {
		return nil, Source{}, ErrExpired
	}
	dest, ok, err := vaultExists()
	if err != nil {
		return nil, Source{}, err
	}
	if ok {
		return nil, Source{}, fmt.Errorf("%w (%s)", ErrVaultExists, dest)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, Source{}, err
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		return nil, Source{}, err
	}
	if !SameFingerprint(VaultFingerprint(fi.BackupSignPub), vaultFP) {
		return nil, Source{}, ErrVaultMismatch
	}
	v, err := vault.OpenWithTransferKey(path, req.priv, ctr, func(v *vault.Vault) error {
		if !SameFingerprint(VaultFingerprint(v.BackupSigningPublic()), vaultFP) {
			return ErrVaultMismatch
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, vault.ErrNoSlot) {
			return nil, Source{}, fmt.Errorf("%w: the file has no unexpired transfer slot for this request "+
				"(approve this request on the old machine and copy the transfer file `enroll-approve --out` wrote, not a backup; "+
				"or the two machines' clocks differ by more than %d minutes)", err, int(Lifetime/time.Minute))
		}
		return nil, Source{}, err
	}
	src := Source{Gen: v.Generation(), VaultFP: VaultFingerprint(v.BackupSigningPublic())}
	if err := v.EnrollDevice(newPass, be); err != nil {
		v.Close()
		return nil, Source{}, err
	}
	v.RemoveTransferSlots()
	if src.LogSeq, src.LogMAC, err = v.StartNewLog(); err != nil {
		v.Close()
		return nil, Source{}, err
	}
	if beforeWrite != nil {
		if err := beforeWrite(v, src); err != nil {
			v.Close()
			return nil, Source{}, err
		}
	}
	if err := v.SaveNew(dest); err != nil {
		v.Close()
		if errors.Is(err, os.ErrExist) {
			return nil, Source{}, fmt.Errorf("%w (%s)", ErrVaultExists, dest)
		}
		return nil, Source{}, err
	}
	return v, src, nil
}
