package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"coffer/internal/crypto/recovery"
	"coffer/internal/crypto/sym"
	"coffer/internal/crypto/xwing"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

// newKDFParams yields KDF parameters for new device slots. Tests replace it
// with the minimum accepted parameters; production uses the spec defaults.
var newKDFParams = sym.DefaultKDFParams

// ErrStale is returned by Save when another instance has saved the vault
// since this one was opened or last saved (the file on disk has another
// generation, or the machine counter moved past this instance's). Nothing
// is written; reopen the vault and redo the change.
var ErrStale = errors.New("vault: vault was saved by another instance; reopen it")

// ErrExists is returned by Put when another item already has that name.
var ErrExists = errors.New("vault: an item with that name already exists")

// MaxNameLen bounds an item name in bytes (names reach the audit log and
// prompts; audit finding A-05).
const MaxNameLen = 256

const (
	infoBody       = "coffer body v1"
	infoLog        = "coffer log v1"
	infoPrevLog    = "coffer prev log keys v1"
	infoBackupSign = "coffer backup-sign v1"
	logCheckLabel  = "coffer log key check v1"
)

type pendingDelete struct {
	be     hw.Backend
	handle []byte
}

// Vault is an unlocked vault. Only the VDK, the cached device KEK and the
// log key are held in plaintext (in locked memory); item secrets stay sealed
// until Reveal. All methods are safe for concurrent use.
type Vault struct {
	mu     sync.Mutex // see lock
	sec    sync.Mutex // guards the secrets; see lock
	wiped  bool       // sec: Wipe ran
	closed bool       // mu: Close ran
	path   string
	ctr    hw.Counter
	be     hw.Backend // nil when opened via a KEM slot until EnrollDevice

	hdr header
	// keys is one locked buffer holding vdk | kek | logKey | prevLogKey, so a single
	// Lock/Unlock covers them (page locks are not reference-counted).
	keys   []byte
	vdk    []byte // keys[0:32]
	kek    []byte // keys[32:64]; valid only if hasKEK
	hasKEK bool
	items  []itemJSON

	logKey           []byte // keys[64:96]
	prevLogKey       []byte // keys[96:128]; valid only if hasPrevLog
	hasPrevLog       bool
	oldLogKeys       []byte // concatenated 32-byte log keys retired by Rekey, oldest first; persisted sealed
	backupSignSealed []byte
	// dirty: changed in memory since the last read or Save.
	dirty bool
	// structural: a change since the last Save that needs a rollback
	// checkpoint (anything but SetLogHead): the next Save writes the
	// header counter c+1 and then increments the machine counter (R20).
	structural bool
	// migrated: opened from a Plan 1 header (no counter), for the audit
	// entry's Method; stays set for the session. needMigrate: the file on
	// disk still has that header, so the next Save is structural.
	migrated, needMigrate bool
	// itemsMigrated: the body was v1 and its items were migrated to v2 in
	// memory on open (decryptBody sets dirty and structural with it, so the
	// first Save writes v2 as a counter checkpoint); stays set for the
	// session.
	itemsMigrated bool
	// Counter rebase (Task 11). upgradeCtr: the file is guarded by ctr, an
	// earlier counter kind (the soft counter) that upgradeCtr succeeds
	// (hw.SuccessorCounter); RebaseCounter (explicit: `coffer device
	// upgrade`) moves it. Then the file on disk is guarded by prevCtr and
	// the next Save writes it under ctr at ctr.Read()+1 (setting ctr up if
	// needed). rebasedFrom names the earlier kind for the audit entry and
	// stays set for the session.
	upgradeCtr hw.Counter
	prevCtr    hw.Counter
	// retire: the earlier counter after a rebase, until its retiring
	// Increment succeeds (retireErr: the last failure).
	retire      hw.Counter
	retireErr   error
	needRebase  bool
	rebasedFrom string
	// rebaseTo: the counter RebaseCounter moved to, for AbortRebase.
	rebaseTo hw.Counter
	// afterMove (tests): runs in a rebasing Save between recording the
	// move and the rebasing write; an error fails the Save there.
	afterMove func() error
	// counterAside: where a recovery-key restore moved this machine's
	// unreadable counter store (hw.ReplaceableCounter), "" if it did not.
	counterAside string

	// pending: device handles replaced in this session that the file on
	// disk still references; deleted after the next successful Save.
	pending []pendingDelete
	// unsaved: a handle enrolled in this session that no saved file
	// references yet; deleted if replaced again or on Close before Save.
	unsaved *pendingDelete

	// fresh: returned by Create and not saved or changed since (dirty is
	// checked too); the only state in which Discard may destroy the vault.
	fresh bool
}

// ---- locks ----
//
// Two mutexes guard a Vault (lock order: mu, then sec):
//   - sec guards the secrets: keys (vdk, kek, logKey, prevLogKey), hasKEK,
//     hasPrevLog, oldLogKeys, items, backupSignSealed and wiped. It is
//     never held across file, counter or device I/O, a KDF or a prompt,
//     so Wipe (sec only) never waits for those. It also guards a prepared
//     Change's bytes and wiped flag (WipeChange). The only lock taken
//     under it is a secret source's (PreparePutFrom and the lock-set and
//     lock-remove plans call the source under lock()), which must be a
//     leaf held for a copy only (see LockSource).
//   - mu guards everything else and serialises the methods; Save and
//     SaveNew hold it across their I/O and take sec only to seal.
// Most methods hold both for their whole run (lock/unlock): their work is
// CPU only. The ones with I/O hold mu and take sec around each secret
// access, re-checking wiped each time.

// lock takes both mutexes.
func (v *Vault) lock() {
	v.mu.Lock()
	v.sec.Lock()
}

// unlock releases both mutexes.
func (v *Vault) unlock() {
	v.sec.Unlock()
	v.mu.Unlock()
}

// dead reports whether v was closed or wiped. Caller holds both mutexes.
func (v *Vault) dead() bool { return v.closed || v.wiped }

// ---- locked-memory helpers ----

func newVault(path string, ctr hw.Counter) *Vault {
	v := &Vault{path: path, ctr: ctr, keys: make([]byte, 128)}
	_ = secmem.Lock(v.keys) // best effort; not all platforms support it
	v.vdk, v.kek = v.keys[0:32:32], v.keys[32:64:64]
	v.logKey, v.prevLogKey = v.keys[64:96:96], v.keys[96:128:128]
	return v
}

func (v *Vault) setKEK(k []byte) {
	copy(v.kek, k)
	v.hasKEK = true
}

func logCheck(logKey []byte) []byte {
	m := hmac.New(sha256.New, logKey)
	m.Write([]byte(logCheckLabel))
	return m.Sum(nil)
}

// sealUnder seals pt under HKDF(vdk, info) with aad.
func sealUnder(vdk []byte, info string, pt, aad []byte) ([]byte, error) {
	k := sym.Derive(vdk, info)
	defer secmem.Wipe(k)
	return sym.Seal(k, pt, aad)
}

func openUnder(vdk []byte, info string, ct, aad []byte) ([]byte, error) {
	k := sym.Derive(vdk, info)
	defer secmem.Wipe(k)
	return sym.Open(k, ct, aad)
}

// writeAtomic replaces the vault file (a variable for tests).
var writeAtomic = store.WriteAtomic

// syncDir makes a new directory entry durable (a test hook).
var syncDir = store.SyncDir

// writeNew creates path (which must not exist) with data, fsyncs it, and
// fsyncs its directory, so a crash cannot lose the new entry after the
// caller has stepped the rollback counter (audit finding A-11).
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// ---- create / open ----

// Create makes a new vault at path (which must not exist) with a device slot
// for be/pass and a recovery slot. The file is written at machine counter
// c+1, then the counter is incremented (no jumps). The returned recovery key must be shown to
// the user once and then wiped by the caller.
//
// The create keeps O_EXCL semantics (fail if the file exists) and fsyncs the
// file; it runs under store.Lock so it cannot race another writer.
func Create(path string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, *recovery.Key, error) {
	unlock, err := store.Lock(path)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	if _, err := os.Lstat(path); err == nil {
		return nil, nil, fmt.Errorf("vault: %s already exists", path)
	}
	vaultID := make([]byte, vaultIDLen)
	if _, err := rand.Read(vaultID); err != nil {
		return nil, nil, err
	}
	v := newVault(path, ctr)
	v.be = be
	var ok bool
	defer func() {
		if !ok {
			v.Close()
		}
	}()
	if _, err := rand.Read(v.vdk); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(v.logKey); err != nil {
		return nil, nil, err
	}
	v.hdr.VaultID = vaultID
	// The device key first (it may prompt, and the prompt may be
	// cancelled), the counter after it (final-review I2): a cancelled or
	// failed enrollment then never leaves a counter set up for nothing.
	dev, kdf, kek, err := newDeviceSlot(vaultID, v.vdk, pass, be, "create vault")
	if err != nil {
		return nil, nil, err
	}
	v.setKEK(kek)
	secmem.Wipe(kek)
	v.hdr.KDF = kdf
	v.hdr.Slots = []slot{dev}
	rk, err := v.installRecovery()
	if err != nil {
		be.Delete(dev.Handle)
		return nil, nil, err
	}
	ctr, err = hw.PrepareCounter(ctr)
	if err != nil {
		rk.Wipe()
		be.Delete(dev.Handle)
		return nil, nil, fmt.Errorf("vault: set up the rollback counter: %w", err)
	}
	v.ctr = ctr
	c, err := ctr.Read()
	if err != nil {
		rk.Wipe()
		be.Delete(dev.Handle)
		return nil, nil, fmt.Errorf("vault: read counter: %w", err)
	}
	data, err := v.encodeAt(1, c+1)
	if err == nil {
		err = writeNew(path, data)
	}
	if err != nil {
		rk.Wipe()
		be.Delete(dev.Handle)
		return nil, nil, err
	}
	v.setWritten(1, c+1)
	if err := increment(ctr, c+1); err != nil {
		// The file was created by us (O_EXCL) a moment ago and its recovery
		// key is about to be wiped unseen: remove it rather than leave a
		// vault nobody can recover.
		rk.Wipe()
		os.Remove(path)
		be.Delete(dev.Handle)
		return nil, nil, err
	}
	ok = true
	v.fresh = true
	return v, rk, nil
}

// recoveryParts is a fresh recovery key with everything the vault keeps of
// it: the recovery slot wrapping vdk, recovery_pub, backup_sign_pub and the
// backup-signing private key sealed under vdk.
type recoveryParts struct {
	rk         *recovery.Key
	slot       slot
	pub        []byte
	signPub    []byte
	signSealed []byte
}

// newRecovery generates a recovery key for the vault vaultID whose VDK is
// vdk. On error nothing needs wiping.
func newRecovery(vaultID, vdk []byte) (*recoveryParts, error) {
	rk, err := recovery.Generate()
	if err != nil {
		return nil, err
	}
	pub := rk.KEM().Public()
	rs, err := newKEMSlot(slotRecovery, vaultID, pub, vdk, nil)
	if err != nil {
		rk.Wipe()
		return nil, err
	}
	sk := rk.SigningKey()
	defer secmem.Wipe(sk)
	sealed, err := sealUnder(vdk, infoBackupSign, sk, vaultID)
	if err != nil {
		rk.Wipe()
		return nil, err
	}
	return &recoveryParts{
		rk: rk, slot: rs, pub: pub, signSealed: sealed,
		signPub: slices.Clone([]byte(sk.Public().(ed25519.PublicKey))),
	}, nil
}

// installRecovery generates a recovery key, (re)places the recovery slot,
// recovery_pub, backup_sign_pub and the sealed backup-signing key under the
// current VDK. Only Create uses it (a new vault: nothing was ever wrapped
// to an earlier key); RotateRecovery also rekeys. Caller holds the lock
// (or owns v exclusively).
func (v *Vault) installRecovery() (*recovery.Key, error) {
	rp, err := newRecovery(v.hdr.VaultID, v.vdk)
	if err != nil {
		return nil, err
	}
	slots := slices.DeleteFunc(slices.Clone(v.hdr.Slots), func(s slot) bool { return s.Type == slotRecovery })
	v.hdr.Slots = append(slots, rp.slot)
	v.hdr.RecoveryPub = rp.pub
	v.hdr.BackupSignPub = rp.signPub
	v.backupSignSealed = rp.signSealed
	return rp.rk, nil
}

func readVault(path string) (*header, []byte, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, err
	}
	return parseFile(b)
}

// Open unlocks the vault with the device slot: hw secret from the slot's
// backend plus the passphrase. be is used when its Name matches the slot's
// backend; otherwise the slot's backend is resolved with hw.Lookup (an
// unregistered one gives an error wrapping hw.ErrUnknownBackend). A wrong
// passphrase yields ErrWrongPassphrase and nothing is written.
func Open(path string, pass []byte, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	return OpenFrom(path, PlainPass(pass), be, ctr)
}

// OpenFrom is Open with the passphrase from src, taken for the key
// derivation only: after the file was read, and (as in deviceKEK) never
// across a device call or prompt.
func OpenFrom(path string, src PassSource, be hw.Backend, ctr hw.Counter) (*Vault, error) {
	h, hb, sealed, err := readVault(path)
	if err != nil {
		return nil, err
	}
	ds := h.deviceSlot()
	if ds == nil {
		return nil, fmt.Errorf("%w: vault has no device slot", ErrNoSlot)
	}
	if err := checkHandle(ds.Handle); err != nil {
		return nil, err
	}
	// The slot names its backend; the caller's be is only the default. A
	// different name is resolved through the registry (the name is bound
	// into the slot AAD, so editing it cannot unwrap the VDK).
	if ds.Backend != be.Name() {
		rb, err := hw.Lookup(ds.Backend, filepath.Dir(path))
		if err != nil {
			return nil, fmt.Errorf("vault: the device slot needs backend %q: %w", ds.Backend, err)
		}
		be = rb
	}
	kek, err := deviceKEK(be, ds.Handle, src, h.KDF, "unlock vault", nil)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(kek)
	vdk, err := ds.openDevice(h.VaultID, kek)
	if err != nil {
		return nil, err
	}
	v, err := finishOpen(path, h, hb, sealed, vdk, ctr)
	if err != nil {
		return nil, err
	}
	v.setKEK(kek)
	v.be = be
	return v, nil
}

// OpenWithKEM unlocks the vault with an X-Wing private key through an
// unexpired transfer slot, enforcing the rollback counter (unlike
// OpenWithTransferKey). It never tries the recovery slot: X-Wing is a public-key KEM, so anyone who
// read recovery_pub could have wrapped a VDK of their own to it; a
// recovery-slot open needs the whole recovery key (OpenWithRecovery), which
// also authenticates the vault's creator (audit finding A-03).
func OpenWithKEM(path string, priv *xwing.PrivateKey, ctr hw.Counter) (*Vault, error) {
	return openKEM(path, priv, nil, ctr, nil, true)
}

// OpenWithTransferKey is OpenWithKEM restricted to unexpired transfer slots:
// the recovery slot is never tried. Device transfer uses it, so a file whose
// recovery slot happens to be wrapped to the (public) transfer key is not
// accepted as an approved transfer.
//
// The rollback counter is neither checked nor touched: the file's header
// counter is the source machine's. The adopting SaveNew writes this
// machine's counter c+1 and increments it (R20: no jumps).
//
// verify (if not nil) is called on the opened vault - whose header is then
// authenticated; if it fails, the vault is closed and its error returned
// with nothing written anywhere.
func OpenWithTransferKey(path string, priv *xwing.PrivateKey, ctr hw.Counter, verify func(*Vault) error) (*Vault, error) {
	return openKEM(path, priv, nil, ctr, verify, false)
}

// openKEM opens through the recovery slot with rk (if rk is not nil; priv
// is then ignored), or else through an unexpired transfer slot with priv;
// enforce applies the rollback counter. A recovery open requires the
// (authenticated) header's backup_sign_pub to be rk's signing key: only
// the key's owner can have sealed the matching private key in the body.
func openKEM(path string, priv *xwing.PrivateKey, rk *recovery.Key, ctr hw.Counter, verify func(*Vault) error, enforce bool) (*Vault, error) {
	h, hb, sealed, err := readVault(path)
	if err != nil {
		return nil, err
	}
	want := slotTransfer
	if rk != nil {
		want, priv = slotRecovery, rk.KEM()
	}
	t := now()
	for i := range h.Slots {
		s := &h.Slots[i]
		if !s.usableKEMSlot(t) || s.Type != want {
			continue
		}
		vdk, err := s.openKEM(h.VaultID, priv)
		if err != nil {
			continue
		}
		v, err := decryptBody(path, h, hb, sealed, vdk, ctr)
		if err != nil {
			return nil, err
		}
		if rk != nil {
			sk := rk.SigningKey()
			ok := bytes.Equal(h.BackupSignPub, sk.Public().(ed25519.PublicKey))
			secmem.Wipe(sk)
			if !ok {
				v.Close()
				return nil, formatErr("the vault was not created with this recovery key (backup signing key mismatch)")
			}
		}
		if verify != nil {
			if err := verify(v); err != nil {
				v.Close()
				return nil, err
			}
		}
		if enforce {
			if err := enforceCounter(v, h, ctr); err != nil {
				return nil, err
			}
		}
		return v, nil
	}
	return nil, ErrNoSlot
}

// OpenWithRecovery unlocks the vault file at path with the recovery key,
// enforcing the rollback counter (no device backend needed; the device KEK
// stays unknown, so Rekey and RotateRecovery need EnrollDevice first). It
// is not the restore path: restore (package backup) opens the backup
// through vault.Restore after checking the backup's signature with the
// key derived from rk.
func OpenWithRecovery(path string, rk *recovery.Key, ctr hw.Counter) (*Vault, error) {
	return openKEM(path, nil, rk, ctr, nil, true)
}

// finishOpen takes ownership of vdk (wiping it on failure), opens and checks
// the body, enforces the rollback counter, and builds the Vault. Every open
// of a file on disk goes through here; only Restore (an explicit, user-driven
// rollback) and the in-memory backup check use decryptBody without it.
func finishOpen(path string, h *header, hb, sealed, vdk []byte, ctr hw.Counter) (*Vault, error) {
	v, err := decryptBody(path, h, hb, sealed, vdk, ctr)
	if err != nil {
		return nil, err
	}
	if err := enforceCounter(v, h, ctr); err != nil {
		return nil, err
	}
	return v, nil
}

// rollbackRemedy ends every rollback refusal.
const rollbackRemedy = "Either an older copy of the vault is being opened (for example one put back by a sync tool or " +
	"by hand, or a copy superseded by a restore), or someone rolled the file back. If you meant to replace this " +
	"machine's copy with an older state, restore it from a backup with `coffer restore --force <backup>`; " +
	"otherwise investigate before going on"

// rollbackErr explains a rollback refusal (file counter h vs machine
// counter c) and what to do about it; it matches ErrRollback.
func rollbackErr(gen, h, c uint64) error {
	return fmt.Errorf("%w: this file (generation %d) carries counter %d, but this machine is at counter %d. %s",
		ErrRollback, gen, h, c, rollbackRemedy)
}

// increment steps the machine counter and checks it landed on want (the
// value just written into a header): anything else means another writer
// moved it meanwhile.
func increment(ctr hw.Counter, want uint64) error {
	n, err := ctr.Increment()
	if err != nil {
		return fmt.Errorf("vault: increment counter: %w", err)
	}
	if n != want {
		return fmt.Errorf("vault: the machine counter moved to %d meanwhile (expected %d); reopen the vault", n, want)
	}
	return nil
}

// checkCounter applies the open rule (R20) to an authenticated header h of
// the file at path, with c the machine counter: h == c opens; h == c+1 is a
// save that crashed before its increment, so the counter catches up (under
// store.Lock on path, re-checked there: Increment is not idempotent, and two
// openers catching up at once would otherwise overshoot); anything else is a
// rollback. A Plan 1 header (no counter) opens only while the machine
// counter is still 0 (nothing on this machine has been migrated yet: an
// older Plan 1 copy put back after the migration is refused) and the Plan 1
// per-vault counter is not past its generation (the Plan 1 check). It
// reports whether h is a Plan 1 header.
func checkCounter(h *header, path string, ctr hw.Counter) (plan1 bool, err error) {
	c, err := ctr.Read()
	if err != nil {
		return false, fmt.Errorf("vault: read counter: %w", err)
	}
	if h.Counter == 0 {
		lc, ok := ctr.(hw.LegacyCounter)
		if !ok {
			return true, errors.New("vault: this vault predates the machine rollback counter (Plan 1 format) and " +
				"this machine's counter cannot check its Plan 1 counter; open it once with the software counter to migrate it")
		}
		if c != 0 {
			return true, fmt.Errorf("%w: this file (generation %d) predates the machine rollback counter (Plan 1 format), "+
				"but this machine's counter is already at %d, so the vault was migrated since and this is an older copy. %s",
				ErrRollback, h.Generation, c, rollbackRemedy)
		}
		l, err := lc.ReadLegacy(h.VaultID)
		if err != nil {
			return true, fmt.Errorf("vault: read Plan 1 counter: %w", err)
		}
		if h.Generation < l {
			return true, fmt.Errorf("%w: this file is generation %d, but this machine has already seen generation %d "+
				"of this vault. %s", ErrRollback, h.Generation, l, rollbackRemedy)
		}
		return true, nil
	}
	switch {
	case h.Counter == c:
		return false, nil
	case c != ^uint64(0) && h.Counter == c+1:
		// Written, then a crash before the increment: catch up.
		return false, catchUp(h, path, ctr)
	}
	return false, rollbackErr(h.Generation, h.Counter, c)
}

// catchUp increments the counter to h.Counter under store.Lock on path,
// unless another opener already did.
func catchUp(h *header, path string, ctr hw.Counter) error {
	unlock, err := store.Lock(path)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	c, err := ctr.Read()
	if err != nil {
		return fmt.Errorf("vault: read counter: %w", err)
	}
	switch {
	case h.Counter == c:
		return nil // caught up meanwhile
	case c != ^uint64(0) && h.Counter == c+1:
		return increment(ctr, h.Counter)
	}
	return rollbackErr(h.Generation, h.Counter, c)
}

// enforceCounter applies checkCounter to a just-decrypted vault; on failure
// it closes v.
func enforceCounter(v *Vault, h *header, ctr hw.Counter) error {
	use, upgrade, err := resolveCounter(h, ctr)
	if err != nil {
		v.Close()
		return err
	}
	plan1, err := checkCounter(h, v.path, use)
	if err != nil {
		v.Close()
		return err
	}
	v.migrated, v.needMigrate = plan1, plan1
	v.ctr, v.upgradeCtr = use, upgrade
	return nil
}

// counterGone is the error for a vault whose hardware counter is missing
// or reset (hw.ErrHardwareGone). coffer never re-creates it on an open:
// whoever can delete it could otherwise reset the rollback protection.
func counterGone(h *header, cause error) error {
	if errors.Is(cause, hw.ErrCounterReplaced) {
		// The store was replaced (a recovery-key restore moved an
		// unreadable one aside), or the file names another machine's.
		return fmt.Errorf("%w (%w): this file (generation %d) is guarded by a %s rollback counter store that this "+
			"machine no longer has (%v): the store was replaced, normally by a `coffer restore --force` after the old one "+
			"became unreadable, so this file is a copy from before that restore. %s", ErrRollback, hw.ErrCounterReplaced,
			h.Generation,
			hw.CounterKindName(hw.CounterFamily(h.CounterKind)), cause, rollbackRemedy)
	}
	why := "it is missing or was reset"
	if cause != nil {
		why = cause.Error()
	}
	return fmt.Errorf("%w: this vault is guarded by the %s rollback counter, but on this machine %s (TPM cleared, "+
		"counter data deleted, or the account's protected data lost). coffer does not re-create it, as that would undo "+
		"the rollback protection. Restore the vault from a backup with `coffer restore --force <backup>` and the "+
		"recovery key", hw.ErrHardwareGone, hw.CounterKindName(h.CounterKind), why)
}

// resolveCounter picks the counter that guards the (authenticated) header
// h: ctr if h names ctr's kind; ctr's predecessor (hw.SuccessorCounter) if
// h names that, as long as ctr is not in use yet (rebase reports true: the
// next Save moves the file onto ctr); otherwise the file is refused. A
// file guarded by the predecessor while ctr is already in use was written
// before this machine switched counters: an older copy (rollback).
func resolveCounter(h *header, ctr hw.Counter) (use, upgrade hw.Counter, err error) {
	// A counter family (one TPM NV index per user; a DPAPI or Keychain
	// store with its id) is used at the instance the authenticated header
	// names, never another one; an instance that is not this machine's
	// refuses to be read (ErrHardwareGone, ErrCounterReplaced).
	bound := false
	if b, ok := ctr.(hw.BindableCounter); ok && h.CounterKind != "" {
		if bc, ok := b.Bind(h.CounterKind); ok {
			ctr, bound = bc, true
		}
	}
	want := hw.CounterKind(ctr)
	if bound || h.CounterKind == want {
		if want != "" {
			// A file of this kind exists only once the counter was set up
			// and incremented: missing, unset or at 0 means gone.
			used, err := hw.CounterInUse(ctr)
			switch {
			case errors.Is(err, hw.ErrHardwareGone):
				return nil, nil, counterGone(h, err)
			case err != nil:
				return nil, nil, fmt.Errorf("vault: read counter: %w", err)
			case !used:
				return nil, nil, counterGone(h, nil)
			}
		}
		return ctr, nil, nil
	}
	if s, ok := ctr.(hw.SuccessorCounter); ok {
		if p := s.Previous(); p != nil && hw.CounterKind(p) == h.CounterKind {
			used, err := hw.CounterInUse(ctr)
			switch {
			case errors.Is(err, hw.ErrHardwareGone):
				// This user has no such counter on this machine yet (for
				// the TPM: no index tagged as theirs). Once it exists the
				// soft-guarded file is refused below; a deleted counter is
				// indistinguishable from "never set up" (accepted residual,
				// known-limitations §4).
			case err != nil:
				return nil, nil, fmt.Errorf("vault: read counter: %w", err)
			case used:
				if h.CounterMove != "" {
					ok, err := moveAccepts(ctr, h.CounterMove)
					if err != nil {
						return nil, nil, err
					}
					if ok {
						// This file recorded a move to ctr that did not
						// finish (it is still the current vault): it stays
						// on the earlier counter until `coffer device
						// upgrade` completes the move.
						return p, ctr, nil
					}
				}
				return nil, nil, fmt.Errorf("%w: this file (generation %d) is guarded by the %s rollback counter, but this "+
					"machine's vault has been moved to the %s counter since (`coffer device upgrade`, a restore, a new or "+
					"transferred vault), so this file is most likely an older copy. %s. (If it is the copy you last used, "+
					"see \"interrupted counter move\" in docs/security/known-limitations.md.)", ErrRollback,
					h.Generation, hw.CounterKindName(h.CounterKind), hw.CounterKindName(hw.CounterFamily(want)), rollbackRemedy)
			}
			// Stays on the earlier counter until an explicit RebaseCounter.
			return p, ctr, nil
		}
	}
	if want == "" {
		// The hardware counter this file is guarded by was not reachable
		// when this coffer chose its backends (it fell back to the soft
		// counter): most likely a passing problem (TPM permissions, a
		// locked-down session). Restoring would make things worse: the
		// restored file would be soft-guarded, and refused once the
		// hardware counter is back. Not hw.ErrHardwareGone.
		return nil, nil, fmt.Errorf("vault: this vault is guarded by the %s rollback counter, which is not reachable "+
			"now (this coffer fell back to the software counter; `coffer status` says why). Fix that, restart the agent "+
			"(`coffer agent stop`; it chose its counter when it started) and try again; do NOT restore from a backup "+
			"unless that hardware is gone for good",
			hw.CounterKindName(h.CounterKind))
	}
	return nil, nil, fmt.Errorf("vault: this vault is guarded by the %s rollback counter, which this coffer does not use "+
		"on this machine (it uses the %s counter): if that counter is only unavailable at the moment, fix that first; "+
		"otherwise restore the vault from a backup with `coffer restore --force` and the recovery key",
		hw.CounterKindName(h.CounterKind), hw.CounterKindName(want))
}

// moveAccepts reports whether a soft-guarded file recording the counter
// move m (header CounterMove, "<kind>@<value>") is still the current
// vault although its successor ctr is in use: the move has not completed,
// i.e. ctr's instance kind is at exactly value, the value it had once set
// up (a completed move writes value+1 and increments). Anything else
// (another kind, a counter that moved on, a record without a value) is
// refused: a copy of the file taken during a move must not open once the
// move completed (security review of the final fix wave).
func moveAccepts(ctr hw.Counter, m string) (bool, error) {
	kind, val, hasVal := strings.Cut(m, "@")
	if !hasVal || hw.CounterFamily(kind) != hw.CounterFamily(hw.CounterKind(ctr)) {
		return false, nil
	}
	want, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return false, nil
	}
	inst := ctr
	if b, ok := ctr.(hw.BindableCounter); ok {
		bc, ok := b.Bind(kind)
		if !ok {
			return false, nil
		}
		inst = bc
	} else if hw.CounterKind(ctr) != kind {
		return false, nil
	}
	c, err := inst.Read()
	if errors.Is(err, hw.ErrHardwareGone) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("vault: read counter: %w", err)
	}
	return c == want, nil
}

// decryptBody takes ownership of vdk (wiping it on failure), opens and
// checks the body and builds the Vault. It does not consult the rollback
// counter (ctr is only stored for later Saves and may be nil).
func decryptBody(path string, h *header, hb, sealed, vdk []byte, ctr hw.Counter) (*Vault, error) {
	v := newVault(path, ctr)
	v.hdr = *h
	copy(v.vdk, vdk)
	secmem.Wipe(vdk)
	ok := false
	defer func() {
		if !ok {
			v.Close()
		}
	}()
	pt, err := openUnder(v.vdk, infoBody, sealed, hb)
	if err != nil {
		return nil, formatErr("body authentication failed")
	}
	defer secmem.Wipe(pt)
	b, migrated, err := decodeBody(v.vdk, h.VaultID, pt)
	if err != nil {
		return nil, err
	}
	if migrated {
		v.itemsMigrated, v.dirty, v.structural = true, true, true
	}
	if b.Generation != h.Generation {
		return nil, formatErr("generation mismatch between header and body")
	}
	lk, err := openUnder(v.vdk, infoLog, b.LogKeySealed, h.VaultID)
	if err != nil {
		return nil, formatErr("log key")
	}
	copy(v.logKey, lk)
	n := len(lk)
	secmem.Wipe(lk)
	if n != 32 {
		return nil, formatErr("log key")
	}
	if !hmac.Equal(logCheck(v.logKey), b.LogKeyCheck) {
		return nil, formatErr("log key check")
	}
	if len(b.PrevLogKeysSealed) > 0 {
		pk, err := openUnder(v.vdk, infoPrevLog, b.PrevLogKeysSealed, h.VaultID)
		if err != nil || len(pk) == 0 || len(pk)%32 != 0 {
			secmem.Wipe(pk)
			return nil, formatErr("previous log keys")
		}
		v.oldLogKeys = pk
	}
	sk, err := openUnder(v.vdk, infoBackupSign, b.BackupSignPrivSealed, h.VaultID)
	if err != nil || len(sk) != ed25519.PrivateKeySize ||
		!bytes.Equal(ed25519.PrivateKey(sk).Public().(ed25519.PublicKey), h.BackupSignPub) {
		secmem.Wipe(sk)
		return nil, formatErr("backup signing key")
	}
	secmem.Wipe(sk)
	v.items = b.Items
	v.backupSignSealed = b.BackupSignPrivSealed
	ok = true
	return v, nil
}

// decodeBody decodes and validates a body plaintext: v2 as is, v1 (no
// body_version) migrated to v2 (migrated reports it). Any other version is
// ErrFormat.
func decodeBody(vdk, vaultID, pt []byte) (b *body, migrated bool, err error) {
	var peek struct {
		Version int `json:"body_version"`
	}
	if err := json.Unmarshal(pt, &peek); err != nil {
		return nil, false, formatErr("body: " + err.Error())
	}
	switch peek.Version {
	case 0:
		var b1 bodyV1
		if err := decodeStrict(pt, &b1); err != nil {
			return nil, false, formatErr("body: " + err.Error())
		}
		if err := b1.validate(); err != nil {
			return nil, false, err
		}
		if b, err = migrateV1(vdk, vaultID, &b1); err != nil {
			return nil, false, err
		}
		migrated = true
	case BodyVersion, BodyVersionInternal, BodyVersionAppUnlock:
		b = &body{}
		if err := decodeStrict(pt, b); err != nil {
			return nil, false, formatErr("body: " + err.Error())
		}
	default:
		return nil, false, formatErr("unsupported body version")
	}
	if err := b.validate(); err != nil {
		return nil, false, err
	}
	return b, migrated, nil
}

// ---- serialisation ----

// encodeWith serialises the vault with header generation gen and body
// generation bodyGen (always equal except in tests). Caller holds the lock.
func (v *Vault) encodeWith(gen, bodyGen uint64) ([]byte, error) {
	h := v.hdr
	h.Generation = gen
	return v.encodeHeader(&h, bodyGen)
}

// encodeAt serialises the vault at generation gen and header counter ctr.
// Caller holds the lock.
func (v *Vault) encodeAt(gen, ctr uint64) ([]byte, error) {
	h := v.hdr
	h.Generation, h.Counter, h.CounterKind = gen, ctr, hw.CounterKind(v.ctr)
	if h.CounterKind != "" {
		h.CounterMove = "" // the move is done: the file is on the new counter
	}
	return v.encodeHeader(&h, gen)
}

// setWritten records that the file now holds generation gen at counter c
// of v.ctr. Caller holds the lock.
func (v *Vault) setWritten(gen, c uint64) {
	v.hdr.Generation, v.hdr.Counter, v.hdr.CounterKind = gen, c, hw.CounterKind(v.ctr)
	if v.hdr.CounterKind != "" {
		v.hdr.CounterMove = ""
	}
}

// encodeHeader serialises the vault under header h (whose bytes become the
// body AAD) with body generation bodyGen. Caller holds the lock.
func (v *Vault) encodeHeader(h *header, bodyGen uint64) ([]byte, error) {
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return v.encodeHeaderBytes(hb, h.VaultID, bodyGen)
}

// encodeHeaderBytes seals the body under the exact header bytes hb (the
// body AAD) and assembles the file. Caller holds the lock.
func (v *Vault) encodeHeaderBytes(hb, vaultID []byte, bodyGen uint64) ([]byte, error) {
	return v.encodeBody(hb, vaultID, bodyGen, v.logKey, v.oldLogKeys)
}

// bodyPlainHook (tests) sees every body plaintext encodeBody seals; it
// must copy what it keeps (the buffer is wiped).
var bodyPlainHook func([]byte)

// encodeBody is encodeHeaderBytes with the body's audit-log key and
// retired log keys given. Caller holds the lock.
func (v *Vault) encodeBody(hb, vaultID []byte, bodyGen uint64, logKey, oldLogKeys []byte) ([]byte, error) {
	lks, err := sealUnder(v.vdk, infoLog, logKey, vaultID)
	if err != nil {
		return nil, err
	}
	var pks []byte
	if len(oldLogKeys) > 0 {
		if pks, err = sealUnder(v.vdk, infoPrevLog, oldLogKeys, vaultID); err != nil {
			return nil, err
		}
	}
	items := v.items
	if items == nil {
		items = []itemJSON{}
	}
	bb, err := json.Marshal(&body{
		Version:              bodyVersionFor(items),
		PrevLogKeysSealed:    pks,
		Generation:           bodyGen,
		Items:                items,
		LogKeySealed:         lks,
		LogKeyCheck:          logCheck(logKey),
		BackupSignPrivSealed: v.backupSignSealed,
	})
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(bb)
	if bodyPlainHook != nil {
		bodyPlainHook(bb)
	}
	sealed, err := sealUnder(v.vdk, infoBody, bb, hb)
	if err != nil {
		return nil, err
	}
	return encodeFile(hb, sealed)
}

// Save writes the vault with generation+1, all while holding store.Lock on
// the vault path (store.ErrBusy is returned, wrapped, if another process
// holds it). The file is replaced atomically via store.WriteAtomic.
//
// Rollback counter (R20), with c the machine counter: after a structural
// change (anything but SetLogHead), or the first save of a Plan 1 vault,
// the file is written with header counter c+1 and then the counter is
// incremented; otherwise (only a new log head, or nothing) the header keeps
// c and the counter is not touched. If the file on disk is not the one this
// instance last read or wrote, or the counter moved past it, Save returns
// ErrStale and writes nothing.
//
// A counter rebase (RebaseCounter) whose new counter needs setting up
// first records the move in the file (recordMoveLocked) before it sets
// the counter up, so a rebase that fails or is interrupted never leaves
// the current vault refused as an older copy (final-review I2). If Save
// fails after such a record was written, Generation has moved; the
// rebase stays pending (Save again, or AbortRebase).
//
// Save holds v.mu across its file and counter I/O but takes v.sec only to
// seal the body (sealLocked), so a Wipe meanwhile never waits for the I/O;
// the Save then fails with ErrClosed, or writes what it sealed before.
func (v *Vault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.Wiped() {
		return ErrClosed
	}
	v.fresh = false // any Save (even a no-op one) ends Discard eligibility
	unlock, err := store.Lock(v.path)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	if err := v.checkOnDiskLocked(); err != nil {
		return err
	}
	if v.needRebase {
		if err := v.recordMoveLocked(); err != nil {
			return err
		}
		if v.afterMove != nil {
			if err := v.afterMove(); err != nil {
				return err
			}
		}
	}
	return v.saveLocked()
}

// sealLocked runs encode (which reads the secrets) under v.sec, failing
// with ErrClosed if v was wiped. Caller holds v.mu but not v.sec: the
// I/O around it runs without v.sec.
func (v *Vault) sealLocked(encode func() ([]byte, error)) ([]byte, error) {
	v.sec.Lock()
	defer v.sec.Unlock()
	if v.wiped {
		return nil, ErrClosed
	}
	return encode()
}

// saveLocked is Save once the lock is held and the file checked. Caller
// holds v.mu (not v.sec) and store.Lock.
func (v *Vault) saveLocked() error {
	c, err := v.syncCounterLocked()
	if err != nil {
		return err
	}
	// Expired transfer slots never reach disk again (old-machine hygiene
	// after an enroll-approve whose transfer was not completed in time).
	v.pruneExpiredTransfers(now())
	structural := v.structural || v.needMigrate || v.needRebase
	hc := c
	if structural {
		hc = c + 1
	}
	gen := v.hdr.Generation + 1
	data, err := v.sealLocked(func() ([]byte, error) { return v.encodeAt(gen, hc) })
	if err != nil {
		return err
	}
	if err := writeAtomic(v.path, data); err != nil {
		return err
	}
	v.setWritten(gen, hc)
	v.unsaved = nil // the enrolled handle is now referenced on disk
	v.dirty, v.structural, v.needMigrate = false, false, false
	if v.needRebase {
		v.needRebase = false // the file is under v.ctr now
		v.retire, v.prevCtr = v.prevCtr, nil
	}
	// Retire the earlier counter (one Increment): every file it guarded is
	// then one step behind it, besides being refused while ctr is in use.
	// Retried by every Save until it succeeds (RetireError reports it).
	v.retireCounterLocked()
	if structural {
		// If this fails the file is one step ahead: the next open or Save
		// catches the counter up.
		if err := increment(v.ctr, hc); err != nil {
			return err
		}
	}
	// Old device handles are only deleted once the file no longer needs them.
	for _, p := range v.pending {
		_ = p.be.Delete(p.handle)
	}
	v.pending = nil
	return nil
}

// recordMoveLocked prepares a rebase onto a counter that needs setting up
// (hw.ProvisionedCounter): the counter is set up (Provision) and, at the
// value s it has then, a structural save under the earlier counter
// records "<kind>@<s>" (CounterMove). The rebasing write that follows (at
// s+1, then Increment) supersedes it. A file carrying the record opens
// under the earlier counter only while the new one is still at s
// (moveAccepts), so a failed rebasing write or a crash after the record
// leaves an openable vault, and a copy of the recorded file is refused
// once the move completed. Remaining window: the set-up itself up to the
// recording save (a failure or crash there leaves the file unrecorded
// while the new counter exists; known-limitations "interrupted counter
// move"). Caller holds v.mu and store.Lock.
func (v *Vault) recordMoveLocked() error {
	p, ok := v.ctr.(hw.ProvisionedCounter)
	if !ok {
		return nil // nothing changes on the new counter before the write
	}
	// used decides below whether a failure may move a just-created store
	// aside again: a read error must not count as "not in use".
	used, err := p.InUse()
	if err != nil && !errors.Is(err, hw.ErrHardwareGone) {
		return fmt.Errorf("vault: read counter: %w", err)
	}
	pc, err := p.Provision()
	if err != nil {
		return fmt.Errorf("vault: set up the rollback counter: %w", err)
	}
	s, err := pc.Read()
	if err == nil {
		if m := hw.CounterKind(pc) + "@" + strconv.FormatUint(s, 10); v.hdr.CounterMove != m {
			err = v.markMoveLocked(m)
		}
	} else {
		err = fmt.Errorf("vault: read counter: %w", err)
	}
	if err != nil {
		// A store this save just created and no file names yet (DPAPI,
		// Keychain) is moved aside again, so the unrecorded file still
		// opens; best effort (a TPM index stays: known-limitations).
		if r, ok := v.ctr.(hw.ReplaceableCounter); ok && !used {
			_, _ = r.ReplaceStore()
		}
		return err
	}
	v.ctr = pc
	return nil
}

// markMoveLocked writes the file under the earlier counter (a structural
// save, like any other: c+1, then Increment) with CounterMove m. On
// failure before the write, CounterMove is as it was. Caller holds v.mu
// and store.Lock; v.needRebase is set.
func (v *Vault) markMoveLocked(m string) error {
	ctr, gen, old := v.ctr, v.hdr.Generation, v.hdr.CounterMove
	v.ctr, v.needRebase, v.structural = v.prevCtr, false, true
	v.hdr.CounterMove = m
	err := v.saveLocked()
	v.ctr, v.needRebase = ctr, true
	if err != nil && v.hdr.Generation == gen {
		v.hdr.CounterMove = old
	}
	return err
}

// openOnDisk opens the vault file for checkOnDiskLocked (a variable for
// tests).
var openOnDisk = func(p string) (io.ReadCloser, error) { return store.OpenRegular(p) }

// checkOnDiskLocked refuses with ErrStale if the file at v.path is a
// different vault or generation than v last read or wrote: another instance
// saved it (an audit-only save does not move the counter, so the counter
// alone cannot tell). A missing file, or one without a well-formed header,
// is left to the write. Caller holds v.mu and store.Lock.
//
// It reads only the prefix and the header (at most maxHeaderLen), through
// a non-blocking open of a regular file only (store.OpenRegular): the
// agent saves its audit head while it locks, with its own lock held and
// the vault decrypted, so whatever another process puts at the path (a
// FIFO, a device, a huge file) must never hold that up. A non-regular file
// there fails the Save.
func (v *Vault) checkOnDiskLocked() error {
	rc, err := openOnDisk(v.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer rc.Close()
	h, err := readHeader(rc)
	if err != nil {
		return err
	}
	if h == nil {
		return nil
	}
	if !bytes.Equal(h.VaultID, v.hdr.VaultID) || h.Generation != v.hdr.Generation {
		return ErrStale
	}
	return nil
}

// readHeader reads the prefix and header of a vault file from r, at most
// prefixLen+maxHeaderLen bytes. A file that is too short or whose prefix or
// header is not well-formed gives (nil, nil); a read error is returned.
func readHeader(r io.Reader) (*header, error) {
	short := func(err error) error {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		return err
	}
	pre := make([]byte, prefixLen)
	if _, err := io.ReadFull(r, pre); err != nil {
		return nil, short(err)
	}
	if string(pre[:len(magic)]) != magic || pre[len(magic)] != formatVersion {
		return nil, nil
	}
	hl := binary.BigEndian.Uint32(pre[len(magic)+1:])
	if hl == 0 || hl > maxHeaderLen {
		return nil, nil
	}
	hb := make([]byte, hl)
	if _, err := io.ReadFull(r, hb); err != nil {
		return nil, short(err)
	}
	h := &header{}
	if decodeStrict(hb, h) != nil || h.validate() != nil {
		return nil, nil
	}
	return h, nil
}

// syncCounterLocked returns the machine counter c for a Save. An instance
// whose last write was not followed by its increment (h == c+1) catches the
// counter up first; a counter past h means another instance saved
// structurally (ErrStale). A Plan 1 vault expects the counter still at 0.
// Caller holds v.mu and store.Lock.
func (v *Vault) syncCounterLocked() (uint64, error) {
	if v.needRebase {
		return v.rebaseCounterLocked()
	}
	c, err := v.ctr.Read()
	if err != nil {
		return 0, fmt.Errorf("vault: read counter: %w", err)
	}
	h := v.hdr.Counter
	switch {
	case v.needMigrate:
		if c != 0 {
			return 0, ErrStale
		}
		return c, nil
	case h == c:
		return c, nil
	case c != ^uint64(0) && h == c+1:
		if err := increment(v.ctr, h); err != nil {
			return 0, err
		}
		return h, nil
	case c > h:
		return 0, ErrStale
	}
	return 0, rollbackErr(v.hdr.Generation, h, c)
}

// rebaseCounterLocked returns the counter for the Save that moves the file
// from v.prevCtr onto v.ctr (ruling: header counter := ctr.Read()+1, write,
// Increment); recordMoveLocked has set v.ctr up already if it needs it. A
// Plan 1 file still expects the earlier counter at 0. Caller holds v.mu
// and store.Lock.
func (v *Vault) rebaseCounterLocked() (uint64, error) {
	if v.needMigrate {
		pc, err := v.prevCtr.Read()
		if err != nil {
			return 0, fmt.Errorf("vault: read counter: %w", err)
		}
		if pc != 0 {
			return 0, ErrStale
		}
	}
	c, err := v.ctr.Read()
	if err != nil {
		return 0, fmt.Errorf("vault: read counter: %w", err)
	}
	if c == ^uint64(0) {
		return 0, errors.New("vault: the machine counter is exhausted")
	}
	return c, nil
}

// SaveNew writes the vault to dest, which must not exist (an error wrapping
// fs.ErrExist otherwise), at generation+1 and machine counter c+1, then
// increments the counter (a structural save; the header's previous counter,
// the source machine's, is ignored), under store.Lock on dest; afterwards v lives at dest and Save writes there.
// It is the last step of a device transfer (package transfer): the file v
// was opened from is left untouched, so device handles queued for deletion
// (still referenced by that file) are forgotten, not deleted.
//
// On failure nothing is left behind: no dest, no lock file created by this
// call; a device key enrolled since the last write stays pending and is
// deleted by Close.
//
// Like Save it holds v.mu across its I/O and v.sec only to seal.
func (v *Vault) SaveNew(dest string) (err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.Wiped() {
		return ErrClosed
	}
	v.fresh = false
	lockPath := dest + ".lock"
	_, lerr := os.Lstat(lockPath)
	createdLock := os.IsNotExist(lerr)
	defer func() {
		if err != nil && createdLock {
			os.Remove(lockPath)
		}
	}()
	unlock, err := store.Lock(dest)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	if _, err := os.Lstat(dest); err == nil {
		return fmt.Errorf("vault: %s: %w", dest, fs.ErrExist)
	} else if !os.IsNotExist(err) {
		return err
	}
	if v.upgradeCtr != nil {
		// A new file (another path or machine) starts on the machine's
		// own counter, not the earlier one this vault was opened under.
		v.ctr, v.upgradeCtr = v.upgradeCtr, nil
	}
	pc, err := hw.PrepareCounter(v.ctr)
	if err != nil {
		return fmt.Errorf("vault: set up the rollback counter: %w", err)
	}
	v.ctr = pc
	c, err := v.ctr.Read()
	if err != nil {
		return fmt.Errorf("vault: read counter: %w", err)
	}
	v.pruneExpiredTransfers(now())
	v.hdr.CounterMove = "" // another machine's counter move means nothing here
	gen := v.hdr.Generation + 1
	data, err := v.sealLocked(func() ([]byte, error) { return v.encodeAt(gen, c+1) })
	if err != nil {
		return err
	}
	if err := writeNew(dest, data); err != nil {
		return err
	}
	if err := increment(v.ctr, c+1); err != nil {
		if rerr := os.Remove(dest); rerr != nil {
			return fmt.Errorf("%w; and removing the new file failed (delete %s by hand): %v", err, dest, rerr)
		}
		return err
	}
	v.setWritten(gen, c+1)
	v.path = dest
	v.unsaved = nil
	v.pending = nil
	v.dirty, v.structural, v.needMigrate = false, false, false
	v.needRebase, v.prevCtr, v.upgradeCtr = false, nil, nil
	return nil
}

// ---- items ----

func (it *itemJSON) public() Item {
	out := Item{
		ID: it.ID, Name: it.Name, Type: it.Type, Tags: slices.Clone(it.Tags),
		Policy: it.Policy, AppUnlock: it.AppUnlock, Version: it.Version, Created: it.Created, Updated: it.Updated,
	}
	if len(it.Fields) > 0 {
		out.Fields = make([]Field, len(it.Fields))
		for i, f := range it.Fields {
			out.Fields[i] = Field{Name: f.Name, Kind: f.Kind, Level: f.Level, FileName: f.FileName}
			switch f.Level {
			case LevelPlain:
				out.Fields[i].Value = slices.Clone(f.Value)
				out.Fields[i].Size = len(f.Value)
			case LevelSecret:
				out.Fields[i].Size = max(len(f.Sealed)-gcmOverhead, 0)
			}
		}
	}
	if it.Lock != nil {
		out.Lock = &LockInfo{Version: it.Lock.Version, KDF: it.Lock.KDF}
	}
	return out
}

func (it *itemJSON) field(name string) *fieldJSON {
	for i := range it.Fields {
		if it.Fields[i].Name == name {
			return &it.Fields[i]
		}
	}
	return nil
}

func (v *Vault) find(nameOrID string) int {
	for i := range v.items {
		if v.items[i].ID == nameOrID {
			return i
		}
	}
	for i := range v.items {
		if v.items[i].Name == nameOrID {
			return i
		}
	}
	return -1
}

func (v *Vault) findID(id string) int {
	for i := range v.items {
		if v.items[i].ID == id {
			return i
		}
	}
	return -1
}

// Items returns all items. Only plain fields carry a Value (a copy).
func (v *Vault) Items() []Item {
	v.lock()
	defer v.unlock()
	out := make([]Item, 0, len(v.items))
	for i := range v.items {
		out = append(out, v.items[i].public())
	}
	return out
}

// Get looks an item up by id, then by name. Only plain fields carry a Value.
func (v *Vault) Get(nameOrID string) (Item, error) {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return Item{}, ErrClosed
	}
	i := v.find(nameOrID)
	if i < 0 {
		return Item{}, ErrNotFound
	}
	return v.items[i].public(), nil
}

// RevealField returns the value of a plain or secret field of the item with
// that id, as a fresh slice that the caller must wipe. A locked field is
// ErrFieldLocked; a missing field ErrNoField.
func (v *Vault) RevealField(id, field string) ([]byte, error) {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return nil, ErrClosed
	}
	i := v.findID(id)
	if i < 0 {
		return nil, ErrNotFound
	}
	it := &v.items[i]
	f := it.field(field)
	switch {
	case f == nil:
		return nil, ErrNoField
	case f.Level == LevelPlain:
		return bytes.Clone(f.Value), nil
	case f.Level == LevelSecret:
		return openField(v.vdk, v.hdr.VaultID, it, f)
	}
	return nil, ErrFieldLocked
}

// ItemsMigrated reports whether the vault was opened from a v1 body this
// session (its items were migrated to v2 in memory; the first Save wrote
// v2). Callers record it in the audit entry's Method.
func (v *Vault) ItemsMigrated() bool {
	v.lock()
	defer v.unlock()
	return v.itemsMigrated
}

// checkFieldList checks a Put's field list and values keys.
func checkFieldList(fields []Field, values map[string][]byte) error {
	if len(fields) > MaxFields {
		return fmt.Errorf("vault: an item has at most %d fields", MaxFields)
	}
	names := make(map[string]bool, len(fields))
	for _, f := range fields {
		if err := ValidFieldName(f.Name); err != nil {
			return err
		}
		if names[f.Name] {
			return fmt.Errorf("vault: duplicate field %q", f.Name)
		}
		names[f.Name] = true
		if !f.Kind.Valid() {
			return fmt.Errorf("vault: field %q has an unknown kind", f.Name)
		}
		if !f.Level.Valid() {
			return fmt.Errorf("vault: field %q has an unknown level", f.Name)
		}
		if f.Kind != KindFile && f.FileName != "" {
			return fmt.Errorf("vault: field %q: only file fields have a file name", f.Name)
		}
	}
	for k := range values {
		if !names[k] {
			return fmt.Errorf("vault: a value was given for %q, which is not a field of the item", k)
		}
	}
	return nil
}

func fieldSource(f Field) string {
	if f.From != "" {
		return f.From
	}
	return f.Name
}

// checkFileTotal refuses rec if the file values of the vault, with rec in
// place of the item at idx (-1: added), would exceed MaxVaultFiles. Plain
// and secret file values count by size; an item with a locked file field
// counts its whole lock blob. Caller holds the lock.
func (v *Vault) checkFileTotal(idx int, rec *itemJSON) error {
	return v.checkFileBytes(idx, fileBytes(rec))
}

// checkFileBytes is checkFileTotal with the file bytes n of the item that
// replaces the one at idx. Caller holds the lock.
func (v *Vault) checkFileBytes(idx, n int) error {
	total := n
	for i := range v.items {
		if i != idx {
			total += fileBytes(&v.items[i])
		}
	}
	if total > MaxVaultFiles {
		return fmt.Errorf("vault: file fields would hold %d bytes in all (limit %d)", total, MaxVaultFiles)
	}
	return nil
}

func fileBytes(it *itemJSON) int {
	n, lockedFile := 0, false
	for i := range it.Fields {
		f := &it.Fields[i]
		if f.Kind != KindFile {
			continue
		}
		switch f.Level {
		case LevelPlain:
			n += len(f.Value)
		case LevelSecret:
			n += max(len(f.Sealed)-gcmOverhead, 0)
		case LevelLocked:
			lockedFile = true
		}
	}
	if lockedFile && it.Lock != nil {
		n += len(it.Lock.Blob)
	}
	return n
}

// Delete removes the item with that id.
func (v *Vault) Delete(id string) error {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return ErrClosed
	}
	i := v.findID(id)
	if i < 0 {
		return ErrNotFound
	}
	v.items = slices.Delete(v.items, i, i+1)
	v.dirty, v.structural = true, true
	return nil
}

// ---- key management (in memory; persisted by Save) ----

// ErrSlotChanged is returned by ApplyPassphrase when the device slot
// changed after PreparePassphrase; nothing was applied.
var ErrSlotChanged = errors.New("vault: the device slot changed meanwhile; retry")

// PassphraseChange is a prepared passphrase change (PreparePassphrase).
// Apply it with ApplyPassphrase; always Discard it afterwards.
type PassphraseChange struct {
	be        hw.Backend
	backend   string
	oldHandle []byte
	newHandle []byte // AuthBackend: object enrolled under the new auth
	kdf       kdfJSON
	kek       []byte
	applied   bool
	discarded bool
}

// Discard wipes the prepared KEK and, unless the change was applied,
// deletes a device object enrolled for it. Safe to call more than once.
func (pc *PassphraseChange) Discard() {
	if pc == nil || pc.discarded {
		return
	}
	pc.discarded = true
	secmem.Wipe(pc.kek)
	if !pc.applied && pc.newHandle != nil {
		_ = pc.be.Delete(pc.newHandle)
	}
}

// WipeKEK zeroes the prepared KEK only (CPU, no device call): for a lock
// that must not wait. Apply then fails closed (the vault is wiped first).
// Safe on nil.
func (pc *PassphraseChange) WipeKEK() {
	if pc != nil {
		secmem.Wipe(pc.kek)
	}
}

// ChangePassphrase rewraps the device slot under a new passphrase (fresh
// salt): PreparePassphrase then ApplyPassphrase.
func (v *Vault) ChangePassphrase(newPass []byte) error {
	pc, err := v.PreparePassphrase(newPass)
	if err != nil {
		return err
	}
	defer pc.Discard()
	return v.ApplyPassphrase(pc)
}

// PreparePassphrase runs the slow part of a passphrase change without
// holding the vault's lock: the KDF on newPass and the device backend call
// (which may show an OS prompt). The backend that opened the vault is used.
// For an hw.AuthBackend, whose object's authValue derives from the
// passphrase, a new object is enrolled under the new auth; the old one is
// deleted only after the next successful Save (see ApplyPassphrase).
func (v *Vault) PreparePassphrase(newPass []byte) (*PassphraseChange, error) {
	return v.PreparePassphraseFrom(PlainPass(newPass))
}

// PreparePassphraseFrom is PreparePassphrase with the new passphrase from
// src, taken for the key derivation only: after the vault's state was read
// (never while waiting for v.mu) and never across a device call.
func (v *Vault) PreparePassphraseFrom(src PassSource) (*PassphraseChange, error) {
	v.lock()
	if v.dead() {
		v.unlock()
		return nil, ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds == nil || v.be == nil || v.be.Name() != ds.Backend {
		v.unlock()
		return nil, errors.New("vault: no device backend for this vault; enroll a device instead")
	}
	pc := &PassphraseChange{be: v.be, backend: ds.Backend, oldHandle: bytes.Clone(ds.Handle)}
	vaultID := bytes.Clone(v.hdr.VaultID)
	v.unlock()

	p := newKDFParams()
	pc.kdf = kdfJSON{Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: p.Salt}
	var err error
	if isAuth(pc.be) {
		// The object's authValue derives from the passphrase: a new object
		// under the new one.
		pc.newHandle, pc.kek, err = enrollKEK(pc.be, vaultID, src, pc.kdf, "change passphrase", v.alive)
	} else {
		pc.kek, err = deviceKEK(pc.be, pc.oldHandle, src, pc.kdf, "change passphrase", v.alive)
	}
	if err != nil {
		return nil, err
	}
	return pc, nil
}

// ApplyPassphrase installs a prepared change (in memory; persisted by
// Save). It fails with ErrSlotChanged, applying nothing, if the device slot
// or backend changed since PreparePassphrase.
func (v *Vault) ApplyPassphrase(pc *PassphraseChange) error {
	var del *pendingDelete
	defer func() { deleteNow(del) }() // last: after both locks are released
	v.lock()
	defer v.unlock()
	if pc == nil || pc.applied || pc.discarded {
		return errors.New("vault: passphrase change already used")
	}
	if v.dead() {
		return ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds == nil || v.be == nil || v.be.Name() != pc.backend || ds.Backend != pc.backend || !bytes.Equal(ds.Handle, pc.oldHandle) {
		return ErrSlotChanged
	}
	ns := *ds
	if pc.newHandle != nil {
		ns.Handle = pc.newHandle
	}
	if err := ns.sealDevice(v.hdr.VaultID, pc.kek, v.vdk); err != nil {
		return err
	}
	if pc.newHandle != nil {
		del = v.retireLocked(ds)
		v.unsaved = &pendingDelete{be: pc.be, handle: pc.newHandle}
	}
	*ds = ns
	v.hdr.KDF = pc.kdf
	v.setKEK(pc.kek)
	v.dirty, v.structural = true, true
	pc.applied = true
	return nil
}

// retireLocked queues the device handle of old for deletion after the next
// successful Save (the file on disk still needs it until then), or, if it
// was never saved, returns it for the caller to delete at once once it has
// released both locks (device I/O never runs under v.sec). Caller holds
// v.mu.
func (v *Vault) retireLocked(old *slot) *pendingDelete {
	switch {
	case v.unsaved != nil && bytes.Equal(v.unsaved.handle, old.Handle):
		// Never saved: nothing on disk needs it.
		d := v.unsaved
		v.unsaved = nil
		return d
	case v.be != nil && v.be.Name() == old.Backend:
		v.pending = append(v.pending, pendingDelete{be: v.be, handle: old.Handle})
	}
	return nil
}

// deleteNow deletes d's device handle (nil: nothing); called with no lock.
func deleteNow(d *pendingDelete) {
	if d != nil {
		_ = d.be.Delete(d.handle)
	}
}

// EnrollDevice replaces the device slot with one for be/pass. The previous
// device key is deleted from its backend after the next successful Save.
// The KDF and the backend calls run with v.mu only (not v.sec), so a Wipe
// meanwhile does not wait for them; the enrollment then fails closed.
func (v *Vault) EnrollDevice(pass []byte, be hw.Backend) error {
	var del *pendingDelete
	defer func() { deleteNow(del) }() // last: after v.mu is released
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.Wiped() {
		return ErrClosed
	}
	ns, kdf, kek, err := enrollSlot(v.hdr.VaultID, pass, be, "enroll device")
	if err != nil {
		return err
	}
	defer secmem.Wipe(kek)
	v.sec.Lock()
	err = ErrClosed
	if !v.wiped {
		if err = ns.sealDevice(v.hdr.VaultID, kek, v.vdk); err == nil {
			v.setKEK(kek)
		}
	}
	v.sec.Unlock()
	if err != nil {
		be.Delete(ns.Handle)
		return err
	}
	if old := v.hdr.deviceSlot(); old != nil {
		del = v.retireLocked(old)
		*old = ns
	} else {
		v.hdr.Slots = append([]slot{ns}, v.hdr.Slots...)
	}
	v.hdr.KDF = kdf
	v.be = be
	v.unsaved = &pendingDelete{be: be, handle: ns.Handle}
	v.dirty, v.structural = true, true
	return nil
}

// RotateRecovery replaces the recovery key (and with it the backup-signing
// key) and rekeys the vault like Rekey: a new VDK and a new audit-log key
// (the previous one stays available from PrevLogKey until Close), every
// item secret re-sealed, and the device and recovery slots wrapped anew
// (transfer slots are dropped). So the old recovery key, even together with
// a backup or transfer file made before the rotation (which hold the old
// VDK), opens nothing written after it; it still opens those older files.
// It is a structural change (a rollback-counter checkpoint at the next
// Save). Like Rekey it fails, changing nothing, if the device KEK is
// unknown (the vault was opened with a recovery or transfer key): enroll a
// device first.
//
// The caller must show the new key to the user only after Save succeeds:
// until then the file on disk still needs the old key. The caller rotates
// the audit log exactly as for Rekey (Save, then audit.Log.RotateKey with
// PrevLogKey and LogKey, SetLogHead, Save).
func (v *Vault) RotateRecovery() (*recovery.Key, error) {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return nil, ErrClosed
	}
	return v.rekeyLocked(true)
}

// Rekey generates a new VDK and a new audit-log key (the previous log key
// stays available from PrevLogKey until Close), re-seals every item secret
// and the backup-signing key, and rewraps the device and recovery slots. Transfer
// slots are dropped (their public keys are not kept). If the vault has a
// device slot whose KEK is unknown (opened via recovery), Rekey fails:
// enroll a device first.
func (v *Vault) Rekey() error {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return ErrClosed
	}
	_, err := v.rekeyLocked(false)
	return err
}

// rekeyLocked is Rekey, with a new recovery key (returned) if rotateRecovery.
// Everything is built aside first: on error v is unchanged. Caller holds
// the lock.
func (v *Vault) rekeyLocked(rotateRecovery bool) (rk *recovery.Key, err error) {
	ds := v.hdr.deviceSlot()
	if ds != nil && !v.hasKEK {
		return nil, errors.New("vault: device key unknown (opened with recovery key); enroll a device before rekeying")
	}
	nv := make([]byte, 32)
	defer secmem.Wipe(nv)
	if _, err := rand.Read(nv); err != nil {
		return nil, err
	}
	nl := make([]byte, 32)
	defer secmem.Wipe(nl)
	if _, err := rand.Read(nl); err != nil {
		return nil, err
	}
	id := v.hdr.VaultID
	items := make([]itemJSON, len(v.items))
	for i := range v.items {
		if items[i], err = resealItem(v.vdk, nv, id, &v.items[i]); err != nil {
			return nil, err
		}
	}
	var rp *recoveryParts
	if rotateRecovery {
		if rp, err = newRecovery(id, nv); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				rp.rk.Wipe()
			}
		}()
	} else {
		sk, err := openUnder(v.vdk, infoBackupSign, v.backupSignSealed, id)
		if err != nil {
			return nil, formatErr("backup signing key")
		}
		bss, err := sealUnder(nv, infoBackupSign, sk, id)
		secmem.Wipe(sk)
		if err != nil {
			return nil, err
		}
		rp = &recoveryParts{pub: v.hdr.RecoveryPub, signPub: v.hdr.BackupSignPub, signSealed: bss}
	}
	var slots []slot
	for i := range v.hdr.Slots {
		s := v.hdr.Slots[i]
		switch s.Type {
		case slotDevice:
			if err = s.sealDevice(id, v.kek, nv); err != nil {
				return nil, err
			}
		case slotRecovery:
			if rotateRecovery {
				s = rp.slot
			} else if s, err = newKEMSlot(slotRecovery, id, v.hdr.RecoveryPub, nv, nil); err != nil {
				return nil, err
			}
		default:
			continue // transfer slots cannot be rewrapped
		}
		slots = append(slots, s)
	}
	v.items = items
	v.backupSignSealed = rp.signSealed
	v.hdr.Slots = slots
	v.hdr.RecoveryPub, v.hdr.BackupSignPub = rp.pub, rp.signPub
	copy(v.vdk, nv)
	copy(v.prevLogKey, v.logKey)
	v.hasPrevLog = true
	v.oldLogKeys = append(v.oldLogKeys, v.logKey...)
	copy(v.logKey, nl)
	v.dirty, v.structural = true, true
	return rp.rk, nil
}

// resealItem returns a copy of it with every secret field sealed again
// under newVDK (Rekey). The item lock is kept byte for byte: its blob is
// sealed under the item lock key, not the VDK (the body around it is
// sealed again under newVDK by the next Save).
func resealItem(oldVDK, newVDK, vaultID []byte, it *itemJSON) (itemJSON, error) {
	out := *it
	out.Fields = slices.Clone(it.Fields)
	for j := range out.Fields {
		f := &out.Fields[j]
		if f.Level != LevelSecret {
			continue
		}
		s, err := openField(oldVDK, vaultID, it, &it.Fields[j])
		if err != nil {
			return itemJSON{}, err
		}
		err = sealField(newVDK, vaultID, &out, f, s)
		secmem.Wipe(s)
		if err != nil {
			return itemJSON{}, err
		}
	}
	return out, nil
}

// PrevLogKey returns a copy of the audit-log key that was in effect before
// the last Rekey in this session, or nil if there was none. The caller must
// wipe it.
func (v *Vault) PrevLogKey() []byte {
	// v.sec only (M-6): a lock path reads the key without waiting for an
	// operation's v.mu; a closed vault is wiped too.
	v.sec.Lock()
	defer v.sec.Unlock()
	if v.wiped || !v.hasPrevLog {
		return nil
	}
	return bytes.Clone(v.prevLogKey)
}

// LogKey returns a copy of the current audit-log key. The caller must wipe it.
func (v *Vault) LogKey() []byte {
	// v.sec only (M-6): a lock path reads the key without waiting for an
	// operation's v.mu; a closed vault is wiped too.
	v.sec.Lock()
	defer v.sec.Unlock()
	if v.wiped {
		return nil
	}
	return bytes.Clone(v.logKey)
}

// LogKeys returns copies of every audit-log key, oldest first, current last
// (previous keys are persisted in the sealed body). The caller must wipe them.
func (v *Vault) LogKeys() [][]byte {
	// v.sec only (M-6): a lock path reads the key without waiting for an
	// operation's v.mu; a closed vault is wiped too.
	v.sec.Lock()
	defer v.sec.Unlock()
	if v.wiped {
		return nil
	}
	var out [][]byte
	for i := 0; i+32 <= len(v.oldLogKeys); i += 32 {
		out = append(out, bytes.Clone(v.oldLogKeys[i:i+32]))
	}
	return append(out, bytes.Clone(v.logKey))
}

// StartNewLog gives the vault a fresh audit-log genesis, for a vault adopted
// on another machine (device transfer) whose log stays behind: it returns
// the old anchor (for the new log's first entry to reference), clears the
// anchor, forgets every previous log key and installs a fresh random log
// key. Persisted by the next Save / SaveNew.
func (v *Vault) StartNewLog() (srcSeq uint64, srcMAC []byte, err error) {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return 0, nil, ErrClosed
	}
	nk := make([]byte, 32)
	defer secmem.Wipe(nk)
	if _, err := rand.Read(nk); err != nil {
		return 0, nil, err
	}
	if v.hdr.LogHead != nil {
		srcSeq, srcMAC = v.hdr.LogHead.Seq, bytes.Clone(v.hdr.LogHead.MAC)
	}
	v.hdr.LogHead = nil
	secmem.Wipe(v.oldLogKeys)
	v.oldLogKeys = nil
	secmem.Wipe(v.prevLogKey)
	v.hasPrevLog = false
	copy(v.logKey, nk)
	v.dirty, v.structural = true, true
	return srcSeq, srcMAC, nil
}

// ID returns a copy of the vault id (authenticated once the vault is open).
func (v *Vault) ID() []byte {
	v.lock()
	defer v.unlock()
	return bytes.Clone(v.hdr.VaultID)
}

// LogHead returns the audit-log anchor stored in the header (0, nil if none).
func (v *Vault) LogHead() (seq uint64, mac []byte) {
	v.lock()
	defer v.unlock()
	if v.dead() || v.hdr.LogHead == nil {
		return 0, nil
	}
	return v.hdr.LogHead.Seq, bytes.Clone(v.hdr.LogHead.MAC)
}

// SetLogHead records the audit-log anchor; it is persisted by the next Save
// (the header is authenticated as the body's AAD). mac must be 32 bytes.
// It is the one change that is not structural: a Save with only a new log
// head does not step the machine counter (R20; see the limitations doc,
// "Audit rollback window").
func (v *Vault) SetLogHead(seq uint64, mac []byte) error {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return ErrClosed
	}
	if len(mac) != 32 {
		return errors.New("vault: log head mac must be 32 bytes")
	}
	v.hdr.LogHead = &logHead{Seq: seq, MAC: bytes.Clone(mac)}
	v.dirty = true
	return nil
}

// Migrated reports whether this vault was opened from a Plan 1 file (no
// machine counter in its header); its first Save wrote the counter. Callers
// record "migrated" in the audit entry's Method.
func (v *Vault) Migrated() bool {
	v.lock()
	defer v.unlock()
	return v.migrated
}

// retireCounterLocked retries the pending retirement of the earlier counter.
// Caller holds v.mu.
func (v *Vault) retireCounterLocked() {
	if v.retire == nil {
		return
	}
	if _, err := v.retire.Increment(); err != nil {
		v.retireErr = err
		return
	}
	v.retire, v.retireErr = nil, nil
}

// RetireError reports why the earlier (soft) counter could not be retired
// after a counter rebase (nil if it was, or nothing is pending); every
// Save retries it.
func (v *Vault) RetireError() error {
	v.lock()
	defer v.unlock()
	if v.retire == nil {
		return nil
	}
	return v.retireErr
}

// CounterUpgrade names the machine counter this vault can move to with
// RebaseCounter ("" if none): it was opened under the earlier (soft)
// counter while the machine's counter succeeds it and is not in use yet.
func (v *Vault) CounterUpgrade() string {
	v.lock()
	defer v.unlock()
	if v.upgradeCtr == nil {
		return ""
	}
	return hw.CounterKindName(hw.CounterFamily(hw.CounterKind(v.upgradeCtr)))
}

// RebaseCounter moves the vault from the earlier (soft) counter it was
// opened under onto this machine's successor counter (CounterUpgrade) at
// the next Save, a structural save that sets the counter up if needed
// (header counter := Read()+1, write, Increment; the earlier counter is
// then retired with one Increment). It is explicit (`coffer device
// upgrade`), never part of an open: a hardware counter that is missing
// cannot be told apart from one that was deleted, so creating it is left
// to a deliberate, authenticated user action.
func (v *Vault) RebaseCounter() error {
	v.lock()
	defer v.unlock()
	if v.dead() {
		return ErrClosed
	}
	if v.upgradeCtr == nil || v.needRebase {
		return errors.New("vault: no rollback counter to move to")
	}
	v.rebasedFrom = hw.CounterKindName(hw.CounterKind(v.ctr))
	v.rebaseTo = v.upgradeCtr
	v.prevCtr, v.ctr, v.upgradeCtr = v.ctr, v.upgradeCtr, nil
	v.needRebase, v.dirty = true, true
	return nil
}

// AbortRebase cancels a RebaseCounter whose Save failed: the vault stays
// on the earlier counter (and CounterUpgrade offers the move again). What
// the failed Save already wrote stays: a file recording the move opens
// under the earlier counter until a later rebase completes it. A no-op if
// no rebase is pending.
func (v *Vault) AbortRebase() {
	v.lock()
	defer v.unlock()
	if !v.needRebase {
		return
	}
	v.ctr, v.upgradeCtr, v.prevCtr = v.prevCtr, v.rebaseTo, nil
	v.needRebase, v.rebasedFrom, v.rebaseTo = false, "", nil
}

// RebasePending reports whether a RebaseCounter is still to be written
// (its Save has not written the file under the new counter yet).
func (v *Vault) RebasePending() bool {
	v.lock()
	defer v.unlock()
	return v.needRebase
}

// CounterMovePending names the counter an earlier, unfinished rebase of
// this file was moving it to ("" if none): the file records the move
// (CounterMove) and is still on the earlier counter.
func (v *Vault) CounterMovePending() string {
	v.lock()
	defer v.unlock()
	if v.hdr.CounterMove == "" || v.hdr.CounterKind != "" {
		return ""
	}
	k, _, _ := strings.Cut(v.hdr.CounterMove, "@")
	return hw.CounterKindName(hw.CounterFamily(k))
}

// CounterRebased names the counter move ("soft → dpapi") done by this
// session's RebaseCounter, or "".
func (v *Vault) CounterRebased() string {
	v.lock()
	defer v.unlock()
	if v.rebasedFrom == "" {
		return ""
	}
	return v.rebasedFrom + " → " + hw.CounterKindName(hw.CounterKind(v.ctr))
}

// Weak reports whether the device slot is passphrase-only (StrengthNone) or
// there is no device slot.
func (v *Vault) Weak() bool {
	v.lock()
	defer v.unlock()
	ds := v.hdr.deviceSlot()
	return ds == nil || ds.Strength == strengthNone
}

// Protection describes the device slot for the audit log and users:
// "<backend> backend, <strength>", e.g. "none backend, passphrase-only
// (weak)"; "no device slot, passphrase-only (weak)" if there is none.
func (v *Vault) Protection() string {
	v.lock()
	defer v.unlock()
	ds := v.hdr.deviceSlot()
	if ds == nil {
		return "no device slot, " + hw.StrengthName(hw.StrengthNone)
	}
	s := hw.StrengthNone
	switch ds.Strength {
	case strengthHardware:
		s = hw.StrengthHardware
	case strengthSoftware:
		s = hw.StrengthSoftware
	}
	return ds.Backend + " backend, " + hw.StrengthName(s)
}

// ErrNotFresh is returned by Discard for a vault that is not exactly as
// Create left it.
var ErrNotFresh = errors.New("vault: only a just-created, unchanged vault can be discarded")

// Discard throws away a vault that was just created and never used (e.g.
// the user did not confirm the recovery key). It refuses with ErrNotFresh,
// touching nothing, unless v came from Create and has not been changed or
// saved since, and the file on disk is still Create's (generation 1, same
// vault id). Otherwise it closes v, then under store.Lock removes the file
// and deletes the device key (be.Delete on the device slot's handle).
// Errors from both steps are returned; the caller should tell the user what
// to remove by hand.
func (v *Vault) Discard() error {
	v.lock()
	if v.dead() {
		v.unlock()
		return ErrClosed
	}
	if !v.fresh || v.dirty {
		v.unlock()
		return ErrNotFresh
	}
	path, be, id, gen := v.path, v.be, bytes.Clone(v.hdr.VaultID), v.hdr.Generation
	var handle []byte
	if ds := v.hdr.deviceSlot(); ds != nil {
		handle = bytes.Clone(ds.Handle)
	}
	v.unlock()

	unlock, err := store.Lock(path)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	// Another process (an agent) may have opened and saved the file since.
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	if fi, err := InspectFile(b); err != nil || fi.Generation != gen || !bytes.Equal(fi.VaultID, id) {
		return ErrNotFresh
	}
	v.Close()
	var errs []error
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Errorf("vault: remove %s: %w", path, err))
	}
	if be != nil && len(handle) > 0 {
		if err := be.Delete(handle); err != nil {
			errs = append(errs, fmt.Errorf("vault: delete device key (%s): %w", be.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// Wipe wipes the key material (VDK, device KEK, audit-log keys, retired
// log keys) and drops the decrypted items and the sealed backup-signing
// key, without waiting for anything but CPU work: it takes only v.sec,
// which no method holds across file, counter or device I/O, a KDF or a
// prompt (v.mu, which Save holds across its I/O, is not needed). Every
// later use fails with ErrClosed; a Save stuck in I/O meanwhile fails
// closed at its next step that needs the keys, or writes the ciphertext it
// sealed before the Wipe. Idempotent. Close it afterwards as usual.
func (v *Vault) Wipe() {
	v.sec.Lock()
	defer v.sec.Unlock()
	v.wipeLocked()
}

// wipeLocked is Wipe; caller holds v.sec.
func (v *Vault) wipeLocked() {
	if v.wiped {
		return
	}
	v.wiped = true
	secmem.Wipe(v.keys)
	_ = secmem.Unlock(v.keys)
	v.hasKEK, v.hasPrevLog = false, false
	secmem.Wipe(v.oldLogKeys)
	v.oldLogKeys = nil
	// Field records: plain values are plaintext, sealed ones ciphertext
	// under item keys; both are zeroed, not only dropped. Readers get
	// clones (Get, Field), so no caller's buffer is touched.
	for i := range v.items {
		for j := range v.items[i].Fields {
			f := &v.items[i].Fields[j]
			secmem.Wipe(f.Value)
			secmem.Wipe(f.Sealed)
		}
	}
	v.items = nil
	v.backupSignSealed = nil
}

// Wiped reports whether v's secrets have been wiped (Wipe or Close).
// Like Wipe it takes only v.sec, so it never waits for I/O.
func (v *Vault) Wiped() bool {
	v.sec.Lock()
	defer v.sec.Unlock()
	return v.wiped
}

// Close wipes all key material (Wipe, first) and deletes a device key
// enrolled in this session that no saved file references. The Vault is
// unusable afterwards.
func (v *Vault) Close() {
	v.Wipe()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.closed = true
	if v.unsaved != nil {
		_ = v.unsaved.be.Delete(v.unsaved.handle)
		v.unsaved = nil
	}
	v.pending = nil
}

// checkPolicyType enforces that grace windows are only allowed on SSH keys.
// CheckPolicyType reports whether policy p is allowed on items of type t
// (grace only on ssh-key items), as Put checks; for validating a change
// before asking the user to confirm it.
func CheckPolicyType(p Policy, t ItemType) error { return checkPolicyType(p, t) }

func checkPolicyType(p Policy, t ItemType) error {
	if p.Mode == PolicyGrace && t != TypeSSHKey {
		return errors.New("vault: grace policy is only allowed on ssh-key items")
	}
	return nil
}
