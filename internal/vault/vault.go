package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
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

// ErrStale is returned by Save when the rollback counter shows that another
// instance has saved a newer generation since this one was opened. Nothing
// is written; reopen the vault and redo the change.
var ErrStale = errors.New("vault: vault was saved by another instance; reopen it")

// ErrExists is returned by Put when another item already has that name.
var ErrExists = errors.New("vault: an item with that name already exists")

const (
	infoBody       = "coffer body v1"
	infoItem       = "coffer item v1"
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
	mu     sync.Mutex
	closed bool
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

// itemAAD binds a sealed secret to vault, item id, version and type.
func itemAAD(vaultID []byte, id string, version uint64, typ ItemType) []byte {
	b := []byte(infoItem)
	b = appendLP(b, vaultID)
	b = appendLP(b, []byte(id))
	b = binary.BigEndian.AppendUint64(b, version)
	return appendLP(b, []byte(typ))
}

func sealItem(vdk, vaultID []byte, it *itemJSON, secret []byte) error {
	k := sym.Derive(vdk, infoItem, []byte(it.ID))
	defer secmem.Wipe(k)
	ct, err := sym.Seal(k, secret, itemAAD(vaultID, it.ID, it.Version, it.Type))
	if err != nil {
		return err
	}
	it.Secret = ct
	return nil
}

func openItem(vdk, vaultID []byte, it *itemJSON) ([]byte, error) {
	k := sym.Derive(vdk, infoItem, []byte(it.ID))
	defer secmem.Wipe(k)
	pt, err := sym.Open(k, it.Secret, itemAAD(vaultID, it.ID, it.Version, it.Type))
	if err != nil {
		return nil, formatErr("item secret")
	}
	return pt, nil
}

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
	return nil
}

// ---- create / open ----

// Create makes a new vault at path (which must not exist) with a device slot
// for be/pass and a recovery slot. The returned recovery key must be shown to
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
	if c, err := ctr.Read(vaultID); err != nil {
		return nil, nil, fmt.Errorf("vault: read counter: %w", err)
	} else if c != 0 {
		return nil, nil, errors.New("vault: counter already exists for new vault id")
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
	data, err := v.encodeWith(1, 1)
	if err == nil {
		err = writeNew(path, data)
	}
	if err != nil {
		rk.Wipe()
		be.Delete(dev.Handle)
		return nil, nil, err
	}
	v.hdr.Generation = 1
	if err := ctr.Advance(vaultID, 1); err != nil {
		// The file was created by us (O_EXCL) a moment ago and its recovery
		// key is about to be wiped unseen: remove it rather than leave a
		// vault nobody can recover.
		rk.Wipe()
		os.Remove(path)
		be.Delete(dev.Handle)
		return nil, nil, fmt.Errorf("vault: advance counter: %w", err)
	}
	ok = true
	v.fresh = true
	return v, rk, nil
}

// installRecovery generates a recovery key, (re)places the recovery slot,
// recovery_pub, backup_sign_pub and the sealed backup-signing key. Caller
// holds the lock (or owns v exclusively).
func (v *Vault) installRecovery() (*recovery.Key, error) {
	rk, err := recovery.Generate()
	if err != nil {
		return nil, err
	}
	kem := rk.KEM()
	pub := kem.Public()
	rs, err := newKEMSlot(slotRecovery, v.hdr.VaultID, pub, v.vdk, nil)
	if err != nil {
		rk.Wipe()
		return nil, err
	}
	sk := rk.SigningKey()
	defer secmem.Wipe(sk)
	sealed, err := sealUnder(v.vdk, infoBackupSign, sk, v.hdr.VaultID)
	if err != nil {
		rk.Wipe()
		return nil, err
	}
	slots := slices.DeleteFunc(slices.Clone(v.hdr.Slots), func(s slot) bool { return s.Type == slotRecovery })
	v.hdr.Slots = append(slots, rs)
	v.hdr.RecoveryPub = pub
	v.hdr.BackupSignPub = slices.Clone([]byte(sk.Public().(ed25519.PublicKey)))
	v.backupSignSealed = sealed
	return rk, nil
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
	kek, err := deviceKEK(be, ds.Handle, pass, h.KDF, "unlock vault")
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

// OpenWithKEM unlocks the vault with an X-Wing private key, trying the
// recovery slot and every unexpired transfer slot.
func OpenWithKEM(path string, priv *xwing.PrivateKey, ctr hw.Counter) (*Vault, error) {
	return openKEM(path, priv, ctr, false, nil)
}

// OpenWithTransferKey is OpenWithKEM restricted to unexpired transfer slots:
// the recovery slot is never tried. Device transfer uses it, so a file whose
// recovery slot happens to be wrapped to the (public) transfer key is not
// accepted as an approved transfer.
//
// verify (if not nil) is called on the opened vault - whose header is then
// authenticated - BEFORE the rollback counter is read or advanced; if it
// fails, the vault is closed and its error returned with nothing written
// anywhere (not even this machine's counter).
func OpenWithTransferKey(path string, priv *xwing.PrivateKey, ctr hw.Counter, verify func(*Vault) error) (*Vault, error) {
	return openKEM(path, priv, ctr, true, verify)
}

func openKEM(path string, priv *xwing.PrivateKey, ctr hw.Counter, transferOnly bool, verify func(*Vault) error) (*Vault, error) {
	h, hb, sealed, err := readVault(path)
	if err != nil {
		return nil, err
	}
	t := now()
	for i := range h.Slots {
		s := &h.Slots[i]
		if !s.usableKEMSlot(t) || (transferOnly && s.Type != slotTransfer) {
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
		if verify != nil {
			if err := verify(v); err != nil {
				v.Close()
				return nil, err
			}
		}
		if err := enforceCounter(v, h, ctr); err != nil {
			return nil, err
		}
		return v, nil
	}
	return nil, ErrNoSlot
}

// OpenWithRecovery unlocks the vault with the recovery key (restore path; no
// device backend needed).
func OpenWithRecovery(path string, rk *recovery.Key, ctr hw.Counter) (*Vault, error) {
	return OpenWithKEM(path, rk.KEM(), ctr)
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

// rollbackErr explains a rollback refusal and what to do about it; it
// matches ErrRollback.
func rollbackErr(fileGen, seen uint64) error {
	return fmt.Errorf("%w: this file is generation %d, but this machine has already seen generation %d of this vault. "+
		"Either an older copy of the vault is being opened (for example a re-enrollment or adoption of a vault this "+
		"machine used before, or an old copy put back), or someone rolled the file back. If you meant to replace this "+
		"machine's copy with an older state, restore it from a backup with `coffer restore --force <backup>`; "+
		"otherwise investigate before going on", ErrRollback, fileGen, seen)
}

// enforceCounter applies the rollback check to a just-decrypted vault and
// catches a lagging counter up; on failure it closes v.
func enforceCounter(v *Vault, h *header, ctr hw.Counter) error {
	c, err := ctr.Read(h.VaultID)
	if err != nil {
		v.Close()
		return fmt.Errorf("vault: read counter: %w", err)
	}
	if h.Generation < c {
		v.Close()
		return rollbackErr(h.Generation, c)
	}
	if h.Generation > c {
		// The file is ahead (e.g. a crash between write and Advance, or a
		// fresh machine): catch the counter up so older copies are refused.
		if err := ctr.Advance(h.VaultID, h.Generation); err != nil {
			v.Close()
			return fmt.Errorf("vault: advance counter: %w", err)
		}
	}
	return nil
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
	var b body
	if err := decodeStrict(pt, &b); err != nil {
		return nil, formatErr("body: " + err.Error())
	}
	if err := b.validate(); err != nil {
		return nil, err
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

// ---- serialisation ----

// encodeWith serialises the vault with header generation gen and body
// generation bodyGen (always equal except in tests). Caller holds the lock.
func (v *Vault) encodeWith(gen, bodyGen uint64) ([]byte, error) {
	h := v.hdr
	h.Generation = gen
	return v.encodeHeader(&h, bodyGen)
}

// encodeHeader serialises the vault under header h (whose bytes become the
// body AAD) with body generation bodyGen. Caller holds the lock.
func (v *Vault) encodeHeader(h *header, bodyGen uint64) ([]byte, error) {
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	lks, err := sealUnder(v.vdk, infoLog, v.logKey, h.VaultID)
	if err != nil {
		return nil, err
	}
	var pks []byte
	if len(v.oldLogKeys) > 0 {
		if pks, err = sealUnder(v.vdk, infoPrevLog, v.oldLogKeys, h.VaultID); err != nil {
			return nil, err
		}
	}
	items := v.items
	if items == nil {
		items = []itemJSON{}
	}
	bb, err := json.Marshal(&body{
		PrevLogKeysSealed:    pks,
		Generation:           bodyGen,
		Items:                items,
		LogKeySealed:         lks,
		LogKeyCheck:          logCheck(v.logKey),
		BackupSignPrivSealed: v.backupSignSealed,
	})
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(bb)
	sealed, err := sealUnder(v.vdk, infoBody, bb, hb)
	if err != nil {
		return nil, err
	}
	return encodeFile(hb, sealed), nil
}

// Save writes the vault with generation+1 and then advances the rollback
// counter, all while holding store.Lock on the vault path (store.ErrBusy is
// returned, wrapped, if another process holds it). The file is replaced
// atomically via store.WriteAtomic.
func (v *Vault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	v.fresh = false // any Save (even a no-op one) ends Discard eligibility
	unlock, err := store.Lock(v.path)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	defer unlock()
	c, err := v.ctr.Read(v.hdr.VaultID)
	if err != nil {
		return fmt.Errorf("vault: read counter: %w", err)
	}
	if c > v.hdr.Generation {
		return ErrStale
	}
	// Expired transfer slots never reach disk again (old-machine hygiene
	// after an enroll-approve whose transfer was not completed in time).
	v.pruneExpiredTransfers(now())
	gen := v.hdr.Generation + 1
	data, err := v.encodeWith(gen, gen)
	if err != nil {
		return err
	}
	if err := store.WriteAtomic(v.path, data); err != nil {
		return err
	}
	v.hdr.Generation = gen
	v.unsaved = nil // the enrolled handle is now referenced on disk
	v.dirty = false
	if err := v.ctr.Advance(v.hdr.VaultID, gen); err != nil {
		return fmt.Errorf("vault: advance counter: %w", err)
	}
	// Old device handles are only deleted once the file no longer needs them.
	for _, p := range v.pending {
		_ = p.be.Delete(p.handle)
	}
	v.pending = nil
	return nil
}

// SaveNew writes the vault to dest, which must not exist (an error wrapping
// fs.ErrExist otherwise), at generation+1 and advances the rollback counter,
// under store.Lock on dest; afterwards v lives at dest and Save writes there.
// It is the last step of a device transfer (package transfer): the file v
// was opened from is left untouched, so device handles queued for deletion
// (still referenced by that file) are forgotten, not deleted.
//
// On failure nothing is left behind: no dest, no lock file created by this
// call; a device key enrolled since the last write stays pending and is
// deleted by Close.
func (v *Vault) SaveNew(dest string) (err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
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
	c, err := v.ctr.Read(v.hdr.VaultID)
	if err != nil {
		return fmt.Errorf("vault: read counter: %w", err)
	}
	if c > v.hdr.Generation {
		return ErrStale
	}
	v.pruneExpiredTransfers(now())
	gen := v.hdr.Generation + 1
	data, err := v.encodeWith(gen, gen)
	if err != nil {
		return err
	}
	if err := writeNew(dest, data); err != nil {
		return err
	}
	if err := v.ctr.Advance(v.hdr.VaultID, gen); err != nil {
		if rerr := os.Remove(dest); rerr != nil {
			return fmt.Errorf("vault: advance counter: %w; and removing the new file failed (delete %s by hand): %v", err, dest, rerr)
		}
		return fmt.Errorf("vault: advance counter: %w", err)
	}
	v.hdr.Generation = gen
	v.path = dest
	v.unsaved = nil
	v.pending = nil
	v.dirty = false
	return nil
}

// ---- items ----

func (it *itemJSON) public() Item {
	out := Item{
		ID: it.ID, Name: it.Name, Type: it.Type, Tags: slices.Clone(it.Tags),
		Policy: it.Policy, Version: it.Version, Created: it.Created, Updated: it.Updated,
	}
	if it.Fields != nil {
		out.Fields = make(map[string]string, len(it.Fields))
		for k, val := range it.Fields {
			out.Fields[k] = val
		}
	}
	return out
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

// Items returns metadata for all items; Secret is nil in every element.
func (v *Vault) Items() []Item {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]Item, 0, len(v.items))
	for i := range v.items {
		out = append(out, v.items[i].public())
	}
	return out
}

// Get looks an item up by id, then by name. Secret is nil.
func (v *Vault) Get(nameOrID string) (Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return Item{}, ErrClosed
	}
	i := v.find(nameOrID)
	if i < 0 {
		return Item{}, ErrNotFound
	}
	return v.items[i].public(), nil
}

// Reveal decrypts an item's secret. The result is a fresh slice that the
// caller must wipe.
func (v *Vault) Reveal(id string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, ErrClosed
	}
	i := v.findID(id)
	if i < 0 {
		return nil, ErrNotFound
	}
	return openItem(v.vdk, v.hdr.VaultID, &v.items[i])
}

// Put adds an item (empty ID) or updates the item with it.ID, bumping its
// Version. A nil Secret on update keeps the existing secret. The caller keeps
// ownership of it.Secret.
func (v *Vault) Put(it Item) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	if it.Name == "" || !it.Type.valid() {
		return errors.New("vault: item needs a name and a valid type")
	}
	if it.Policy.Mode == "" {
		it.Policy.Mode = PolicyConfirm
	}
	if err := it.Policy.validate(); err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	if err := checkPolicyType(it.Policy, it.Type); err != nil {
		return err
	}
	idx := -1
	if it.ID != "" {
		if idx = v.findID(it.ID); idx < 0 {
			return ErrNotFound
		}
	}
	for i := range v.items {
		if i != idx && v.items[i].Name == it.Name {
			return ErrExists
		}
	}
	t := now().UTC()
	rec := itemJSON{
		ID: it.ID, Name: it.Name, Type: it.Type, Tags: slices.Clone(it.Tags),
		Policy: it.Policy, Version: 1, Created: t, Updated: t,
	}
	if len(it.Fields) > 0 {
		rec.Fields = make(map[string]string, len(it.Fields))
		for k, val := range it.Fields {
			rec.Fields[k] = val
		}
	}
	secret := it.Secret
	if idx >= 0 {
		old := &v.items[idx]
		rec.Version = old.Version + 1
		rec.Created = old.Created
		if secret == nil {
			s, err := openItem(v.vdk, v.hdr.VaultID, old)
			if err != nil {
				return err
			}
			defer secmem.Wipe(s)
			secret = s
		}
	} else {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		rec.ID = hex.EncodeToString(id)
	}
	if secret == nil {
		secret = []byte{}
	}
	if err := sealItem(v.vdk, v.hdr.VaultID, &rec, secret); err != nil {
		return err
	}
	if idx >= 0 {
		v.items[idx] = rec
	} else {
		v.items = append(v.items, rec)
	}
	v.dirty = true
	return nil
}

// Delete removes the item with that id.
func (v *Vault) Delete(id string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	i := v.findID(id)
	if i < 0 {
		return ErrNotFound
	}
	v.items = slices.Delete(v.items, i, i+1)
	v.dirty = true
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
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return nil, ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds == nil || v.be == nil || v.be.Name() != ds.Backend {
		v.mu.Unlock()
		return nil, errors.New("vault: no device backend for this vault; enroll a device instead")
	}
	pc := &PassphraseChange{be: v.be, backend: ds.Backend, oldHandle: bytes.Clone(ds.Handle)}
	vaultID := bytes.Clone(v.hdr.VaultID)
	v.mu.Unlock()

	p := newKDFParams()
	pc.kdf = kdfJSON{Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: p.Salt}
	passKey := passKeyFor(newPass, pc.kdf)
	defer secmem.Wipe(passKey)
	handle := pc.oldHandle
	if _, ok := pc.be.(hw.AuthBackend); ok {
		h, err := enrollDevice(pc.be, vaultID, passKey)
		if err != nil {
			return nil, err
		}
		pc.newHandle, handle = h, h
	}
	hwSecret, err := deviceSecret(pc.be, handle, passKey, "change passphrase")
	if err != nil {
		pc.Discard()
		return nil, err
	}
	pc.kek = sym.KEK(hwSecret, passKey)
	secmem.Wipe(hwSecret)
	return pc, nil
}

// ApplyPassphrase installs a prepared change (in memory; persisted by
// Save). It fails with ErrSlotChanged, applying nothing, if the device slot
// or backend changed since PreparePassphrase.
func (v *Vault) ApplyPassphrase(pc *PassphraseChange) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if pc == nil || pc.applied || pc.discarded {
		return errors.New("vault: passphrase change already used")
	}
	if v.closed {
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
		v.retireLocked(ds)
		v.unsaved = &pendingDelete{be: pc.be, handle: pc.newHandle}
	}
	*ds = ns
	v.hdr.KDF = pc.kdf
	v.setKEK(pc.kek)
	v.dirty = true
	pc.applied = true
	return nil
}

// retireLocked queues the device handle of old for deletion: at once if it
// was never saved, else after the next successful Save (the file on disk
// still needs it until then). Caller holds the lock.
func (v *Vault) retireLocked(old *slot) {
	switch {
	case v.unsaved != nil && bytes.Equal(v.unsaved.handle, old.Handle):
		// Never saved: nothing on disk needs it.
		_ = v.unsaved.be.Delete(v.unsaved.handle)
		v.unsaved = nil
	case v.be != nil && v.be.Name() == old.Backend:
		v.pending = append(v.pending, pendingDelete{be: v.be, handle: old.Handle})
	}
}

// EnrollDevice replaces the device slot with one for be/pass. The previous
// device key is deleted from its backend after the next successful Save.
func (v *Vault) EnrollDevice(pass []byte, be hw.Backend) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	ns, kdf, kek, err := newDeviceSlot(v.hdr.VaultID, v.vdk, pass, be, "enroll device")
	if err != nil {
		return err
	}
	defer secmem.Wipe(kek)
	if old := v.hdr.deviceSlot(); old != nil {
		v.retireLocked(old)
		*old = ns
	} else {
		v.hdr.Slots = append([]slot{ns}, v.hdr.Slots...)
	}
	v.hdr.KDF = kdf
	v.be = be
	v.unsaved = &pendingDelete{be: be, handle: ns.Handle}
	v.setKEK(kek)
	v.dirty = true
	return nil
}

// RotateRecovery replaces the recovery key (and with it the backup-signing
// key). The old recovery key stops working once the vault is saved. The
// caller must show the new key to the user only after Save succeeds: until
// then the file on disk still needs the old key.
func (v *Vault) RotateRecovery() (*recovery.Key, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, ErrClosed
	}
	rk, err := v.installRecovery()
	if err == nil {
		v.dirty = true
	}
	return rk, err
}

// Rekey generates a new VDK and a new audit-log key (the previous log key
// stays available from PrevLogKey until Close), re-seals every item secret
// and the backup-signing key, and rewraps the device and recovery slots. Transfer
// slots are dropped (their public keys are not kept). If the vault has a
// device slot whose KEK is unknown (opened via recovery), Rekey fails:
// enroll a device first.
func (v *Vault) Rekey() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	ds := v.hdr.deviceSlot()
	if ds != nil && !v.hasKEK {
		return errors.New("vault: device key unknown (opened with recovery key); enroll a device before rekeying")
	}
	nv := make([]byte, 32)
	defer secmem.Wipe(nv)
	if _, err := rand.Read(nv); err != nil {
		return err
	}
	nl := make([]byte, 32)
	defer secmem.Wipe(nl)
	if _, err := rand.Read(nl); err != nil {
		return err
	}
	id := v.hdr.VaultID
	items := make([]itemJSON, len(v.items))
	for i := range v.items {
		items[i] = v.items[i]
		s, err := openItem(v.vdk, id, &v.items[i])
		if err != nil {
			return err
		}
		err = sealItem(nv, id, &items[i], s)
		secmem.Wipe(s)
		if err != nil {
			return err
		}
	}
	sk, err := openUnder(v.vdk, infoBackupSign, v.backupSignSealed, id)
	if err != nil {
		return formatErr("backup signing key")
	}
	bss, err := sealUnder(nv, infoBackupSign, sk, id)
	secmem.Wipe(sk)
	if err != nil {
		return err
	}
	var slots []slot
	for i := range v.hdr.Slots {
		s := v.hdr.Slots[i]
		switch s.Type {
		case slotDevice:
			if err := s.sealDevice(id, v.kek, nv); err != nil {
				return err
			}
		case slotRecovery:
			if s, err = newKEMSlot(slotRecovery, id, v.hdr.RecoveryPub, nv, nil); err != nil {
				return err
			}
		default:
			continue // transfer slots cannot be rewrapped
		}
		slots = append(slots, s)
	}
	v.items = items
	v.backupSignSealed = bss
	v.hdr.Slots = slots
	copy(v.vdk, nv)
	copy(v.prevLogKey, v.logKey)
	v.hasPrevLog = true
	v.oldLogKeys = append(v.oldLogKeys, v.logKey...)
	copy(v.logKey, nl)
	v.dirty = true
	return nil
}

// PrevLogKey returns a copy of the audit-log key that was in effect before
// the last Rekey in this session, or nil if there was none. The caller must
// wipe it.
func (v *Vault) PrevLogKey() []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || !v.hasPrevLog {
		return nil
	}
	return bytes.Clone(v.prevLogKey)
}

// LogKey returns a copy of the current audit-log key. The caller must wipe it.
func (v *Vault) LogKey() []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	return bytes.Clone(v.logKey)
}

// LogKeys returns copies of every audit-log key, oldest first, current last
// (previous keys are persisted in the sealed body). The caller must wipe them.
func (v *Vault) LogKeys() [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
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
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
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
	v.dirty = true
	return srcSeq, srcMAC, nil
}

// ID returns a copy of the vault id (authenticated once the vault is open).
func (v *Vault) ID() []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	return bytes.Clone(v.hdr.VaultID)
}

// LogHead returns the audit-log anchor stored in the header (0, nil if none).
func (v *Vault) LogHead() (seq uint64, mac []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.hdr.LogHead == nil {
		return 0, nil
	}
	return v.hdr.LogHead.Seq, bytes.Clone(v.hdr.LogHead.MAC)
}

// SetLogHead records the audit-log anchor; it is persisted by the next Save
// (the header is authenticated as the body's AAD). mac must be 32 bytes.
func (v *Vault) SetLogHead(seq uint64, mac []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrClosed
	}
	if len(mac) != 32 {
		return errors.New("vault: log head mac must be 32 bytes")
	}
	v.hdr.LogHead = &logHead{Seq: seq, MAC: bytes.Clone(mac)}
	v.dirty = true
	return nil
}

// Weak reports whether the device slot is passphrase-only (StrengthNone) or
// there is no device slot.
func (v *Vault) Weak() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	ds := v.hdr.deviceSlot()
	return ds == nil || ds.Strength == strengthNone
}

// Protection describes the device slot for the audit log and users:
// "<backend> backend, <strength>", e.g. "none backend, passphrase-only
// (weak)"; "no device slot, passphrase-only (weak)" if there is none.
func (v *Vault) Protection() string {
	v.mu.Lock()
	defer v.mu.Unlock()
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
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return ErrClosed
	}
	if !v.fresh || v.dirty {
		v.mu.Unlock()
		return ErrNotFresh
	}
	path, be, id, gen := v.path, v.be, bytes.Clone(v.hdr.VaultID), v.hdr.Generation
	var handle []byte
	if ds := v.hdr.deviceSlot(); ds != nil {
		handle = bytes.Clone(ds.Handle)
	}
	v.mu.Unlock()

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

// Close wipes all key material. The Vault is unusable afterwards.
func (v *Vault) Close() {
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
	secmem.Wipe(v.keys)
	_ = secmem.Unlock(v.keys)
	v.hasKEK, v.hasPrevLog = false, false
	secmem.Wipe(v.oldLogKeys)
	v.oldLogKeys = nil
	v.items = nil
	v.backupSignSealed = nil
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
