package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"coffer/internal/crypto/sym"
	"coffer/internal/secmem"
	"golang.org/x/crypto/argon2"
)

// Item lock (spec §6). The locked fields of an item are serialised together
// (encodeLockPlain) and sealed with AES-256-GCM under
//
//	itemKEK = Argon2id(password, salt, lock.KDF)
//
// with AAD lockAAD (vault id, item id, lock version). There is no check
// value and no escrow: a wrong password shows only as the GCM failure, and
// a forgotten one loses the locked fields. The blob lives in the item
// record inside the VDK-sealed body, so vault-wide key changes (Rekey,
// passwd, backup, restore, transfer) carry it byte for byte.
//
// Every change of an item goes through Prepare* (which runs Argon2id and
// the blob crypto without v.mu, holding it only to take a snapshot) and
// ApplyChange (which installs the result under v.mu if the item has not
// changed meanwhile).

// Item lock password bounds (CheckLockPassword).
const (
	MinLockPasswordRunes = 12
	MaxLockPassword      = 1024
)

const (
	infoItemLock     = "coffer item lock v1"
	lockPlainVersion = 1
	lockKeyLen       = 32
)

var (
	// ErrWrongLockPassword: the item lock password did not open the lock.
	ErrWrongLockPassword = errors.New("vault: wrong item lock password")
	// ErrLockPasswordNeeded: the change touches locked fields (TouchesLock)
	// or creates a lock, and the needed password was not given.
	ErrLockPasswordNeeded = errors.New("vault: this change touches locked fields: the item lock password is needed")
	// ErrItemChanged: the item changed (or went away) between Prepare* and
	// ApplyChange, or the version given to a Prepare* is not current.
	ErrItemChanged = errors.New("vault: the item changed meanwhile")

	errItemHasLock = errors.New("vault: the item already has a lock; use change to change its password")
	// errAppUnlockNotLocked: app-unlock needs the SSH key or git field inside an item lock.
	errAppUnlockNotLocked = errors.New("vault: one-use unlock needs the item's SSH private key, password or token to be locked")
	errNoLock             = errors.New("vault: the item has no lock")
	errNotLocked          = errors.New("vault: the field is not locked")
	errLockKDF            = errors.New("vault: item lock parameters out of range")
)

// lockDeriveHook (tests) runs in every Prepare* and RevealLocked that
// derives an item-lock key, after the snapshot and before the derivation.
var lockDeriveHook func()

// CheckLockPassword checks a new item lock password: at least
// MinLockPasswordRunes characters, at most MaxLockPassword bytes, and, if
// oldPass is not nil, different from it. Errors never include either.
func CheckLockPassword(newPass, oldPass []byte) error {
	if n := utf8.RuneCount(newPass); n < MinLockPasswordRunes {
		return fmt.Errorf("vault: an item lock password needs at least %d characters", MinLockPasswordRunes)
	}
	if len(newPass) > MaxLockPassword {
		return fmt.Errorf("vault: an item lock password has at most %d bytes", MaxLockPassword)
	}
	if oldPass != nil && subtle.ConstantTimeCompare(newPass, oldPass) == 1 {
		return errors.New("vault: the new item lock password must differ from the current one")
	}
	return nil
}

// checkGivenLockPassword checks a lock password given to open a lock: nil
// is ErrLockPasswordNeeded, and one longer than any lock password can be
// is ErrWrongLockPassword without a derivation.
func checkGivenLockPassword(pass []byte) error {
	if pass == nil {
		return ErrLockPasswordNeeded
	}
	if len(pass) > MaxLockPassword {
		return ErrWrongLockPassword
	}
	return nil
}

// valid reports whether k is within the bounds an item lock record
// accepts (lockJSON.validate).
func (k LockKDF) valid() bool {
	return k.Time >= 1 && k.Time <= maxTime && k.Threads >= 1 && k.Threads <= maxThreads &&
		k.Memory >= minMemKiB && k.Memory <= maxMemKiB
}

// lockAAD binds a lock blob to its vault, its item and its lock version.
func lockAAD(vaultID []byte, itemID string, version uint64) []byte {
	b := []byte(infoItemLock)
	b = appendLP(b, vaultID)
	b = appendLP(b, []byte(itemID))
	return binary.BigEndian.AppendUint64(b, version)
}

// deriveLockKey returns itemKEK; the caller wipes it.
func deriveLockKey(pass, salt []byte, k LockKDF) []byte {
	return argon2.IDKey(pass, salt, k.Time, k.Memory, k.Threads, lockKeyLen)
}

// ---- blob plaintext ----

// lockEntry is one locked field in the blob plaintext.
type lockEntry struct {
	name     string
	kind     FieldKind
	fileName string
	value    []byte
}

// lockPlainSize is the length of encodeLockPlain(es).
func lockPlainSize(es []lockEntry) int {
	n := 1 + 2
	for _, e := range es {
		n += 2 + len(e.name) + 2 + len(e.kind) + 2 + len(e.fileName) + 4 + len(e.value)
	}
	return n
}

// encodeLockPlain serialises the locked fields:
//
//	0x01 | u16 n | n × (LP16 name | LP16 kind | LP16 fileName | u32 len | value)
//
// (big-endian). The result holds secrets: the caller wipes it.
func encodeLockPlain(es []lockEntry) []byte {
	b := make([]byte, 0, lockPlainSize(es))
	b = append(b, lockPlainVersion)
	b = binary.BigEndian.AppendUint16(b, uint16(len(es)))
	for _, e := range es {
		b = appendLP16(b, e.name)
		b = appendLP16(b, string(e.kind))
		b = appendLP16(b, e.fileName)
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.value)))
		b = append(b, e.value...)
	}
	return b
}

func appendLP16(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

// decodeLockPlain parses a blob plaintext strictly: version 1, 1 to
// MaxFields entries with valid, unique names, known kinds, a file name
// exactly on file fields, non-empty values within their kind's limit, and
// nothing after the last entry. Values are slices of b. Any violation is
// ErrFormat.
func decodeLockPlain(b []byte) ([]lockEntry, error) {
	bad := formatErr("item lock blob")
	if len(b) < 3 || b[0] != lockPlainVersion {
		return nil, bad
	}
	n := int(binary.BigEndian.Uint16(b[1:3]))
	if n < 1 || n > MaxFields {
		return nil, bad
	}
	r := b[3:]
	lp16 := func() (string, bool) {
		if len(r) < 2 {
			return "", false
		}
		l := int(binary.BigEndian.Uint16(r))
		if len(r) < 2+l {
			return "", false
		}
		s := string(r[2 : 2+l])
		r = r[2+l:]
		return s, true
	}
	out := make([]lockEntry, 0, n)
	seen := make(map[string]bool, n)
	for range n {
		name, ok1 := lp16()
		kind, ok2 := lp16()
		fileName, ok3 := lp16()
		if !ok1 || !ok2 || !ok3 || len(r) < 4 {
			return nil, bad
		}
		e := lockEntry{name: name, kind: FieldKind(kind), fileName: fileName}
		vl := uint64(binary.BigEndian.Uint32(r))
		limit := uint64(MaxFieldValue)
		if e.kind == KindFile {
			limit = MaxFileValue
		}
		if vl == 0 || vl > limit || uint64(len(r)-4) < vl {
			return nil, bad
		}
		e.value = r[4 : 4+vl]
		r = r[4+vl:]
		if ValidFieldName(e.name) != nil || seen[e.name] || !e.kind.Valid() ||
			(e.kind == KindFile) != (e.fileName != "") || len(e.fileName) > MaxFileName {
			return nil, bad
		}
		seen[e.name] = true
		out = append(out, e)
	}
	if len(r) != 0 {
		return nil, bad
	}
	return out, nil
}

// matchLocked checks that the blob's entries are exactly the locked fields
// of the item record, in order, by name, kind and file name.
func matchLocked(es []lockEntry, fields []fieldJSON) error {
	j := 0
	for i := range fields {
		f := &fields[i]
		if f.Level != LevelLocked {
			continue
		}
		if j >= len(es) || es[j].name != f.Name || es[j].kind != f.Kind || es[j].fileName != f.FileName {
			return formatErr("item lock blob does not match its fields")
		}
		j++
	}
	if j != len(es) {
		return formatErr("item lock blob does not match its fields")
	}
	return nil
}

// openLock opens lock l of item itemID (whose field records are fields)
// with key. It returns the plaintext (the caller wipes it) and its entries,
// which are slices of it. A blob that does not open is
// ErrWrongLockPassword; one that opens but does not parse or match the
// fields is ErrFormat.
func openLock(key, vaultID []byte, itemID string, l *lockJSON, fields []fieldJSON) ([]byte, []lockEntry, error) {
	plain, err := sym.Open(key, l.Blob, lockAAD(vaultID, itemID, l.Version))
	if err != nil {
		return nil, nil, ErrWrongLockPassword
	}
	es, err := decodeLockPlain(plain)
	if err == nil {
		err = matchLocked(es, fields)
	}
	if err != nil {
		secmem.Wipe(plain)
		return nil, nil, err
	}
	return plain, es, nil
}

// checkLockBlobSize refuses a blob plaintext of plainLen bytes whose blob
// would exceed MaxLockBlob.
func checkLockBlobSize(plainLen int) error {
	if n := plainLen + gcmOverhead; n > MaxLockBlob {
		return fmt.Errorf("vault: the locked fields would need a %d-byte lock blob (limit %d)", n, MaxLockBlob)
	}
	return nil
}

func newLockSalt() ([]byte, error) {
	s := make([]byte, saltLen)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// ---- TouchesLock ----

// TouchesLock reports whether changing item cur (the zero Item for a new
// item) into fin (Put input) with the new values touches its item lock,
// so that the lock password is needed: the sequence of locked fields
// changes (added, removed, renamed, reordered, kind or file name changed),
// values names a locked field, a field's level changes to or from locked
// (or a field takes the value of a locked field), or the type of an item
// with a lock changes.
func TouchesLock(cur, fin Item, values map[string][]byte) bool {
	if cur.Lock != nil && cur.Type != fin.Type {
		return true
	}
	var cl, fl []Field
	for _, f := range cur.Fields {
		if f.Level == LevelLocked {
			cl = append(cl, f)
		}
	}
	for _, f := range fin.Fields {
		if f.Level == LevelLocked {
			fl = append(fl, f)
		}
	}
	if len(cl) != len(fl) {
		return true
	}
	for i := range fl {
		c, f := cl[i], fl[i]
		if c.Name != f.Name || c.Kind != f.Kind || fieldSource(f) != f.Name ||
			f.FileName != "" && f.FileName != c.FileName {
			return true
		}
		if _, ok := values[f.Name]; ok {
			return true
		}
	}
	for _, f := range fin.Fields {
		src := fieldSource(f)
		if cf, ok := cur.Field(src); ok && cf.Level == LevelLocked && (f.Level != LevelLocked || f.Name != src) {
			return true
		}
		if cf, ok := cur.Field(f.Name); ok && (cf.Level == LevelLocked) != (f.Level == LevelLocked) {
			return true
		}
	}
	return false
}

// ---- Change ----

// Change is a prepared item record (Prepare*), installed by ApplyChange.
// It holds the plaintext of the values it still has to seal; Discard
// wipes them. A Change is used once: ApplyChange consumes it whether it
// succeeds or not.
type Change struct {
	rec     itemJSON
	isNew   bool
	base    uint64 // the version of the item it was prepared from
	pending []pendingValue
	used    bool
	wiped   bool // v.sec: a lock zeroed it (WipeChange)
}

// pendingValue is the value of a plain or secret field of the record that
// ApplyChange sets (plain) or seals (secret) under v.mu.
type pendingValue struct {
	field int    // index in rec.Fields
	val   []byte // owned copy; nil: keep the live secret field from
	from  string
	check bool // validate the value against the field's kind
}

// Discard wipes the Change's plaintext values. It may be called more than
// once and after ApplyChange.
func (c *Change) Discard() {
	if c == nil {
		return
	}
	for i := range c.pending {
		secmem.Wipe(c.pending[i].val)
		c.pending[i].val = nil
	}
	c.used = true
}

// ApplyChange installs c under v.mu if the item still has the version c
// was prepared from (else ErrItemChanged; a new item's name must still be
// free, else ErrExists): it opens the kept secret values from the live
// record, validates kept values whose kind changed, seals every secret
// field at the new version, checks the vault's file total and marks the
// vault dirty (a structural change). It consumes c; on error nothing
// changes.
func (v *Vault) ApplyChange(c *Change) error {
	if c == nil {
		return errors.New("vault: no change")
	}
	v.lock()
	defer v.unlock()
	defer c.Discard()
	if c.used {
		return errors.New("vault: the change was already applied or discarded")
	}
	if v.dead() || c.wiped {
		return ErrClosed
	}
	idx := -1
	if !c.isNew {
		if idx = v.findID(c.rec.ID); idx < 0 || v.items[idx].Version != c.base {
			return ErrItemChanged
		}
	}
	for i := range v.items {
		if i != idx && v.items[i].Name == c.rec.Name {
			return ErrExists
		}
	}
	rec := c.rec
	rec.Fields = slices.Clone(c.rec.Fields)
	if _, ok := rec.appUnlockField(); !ok {
		rec.AppUnlock = false // ruling P2-2: the change ended what it applies to
	}
	for _, p := range c.pending {
		f := &rec.Fields[p.field]
		val, opened := p.val, false
		var err error
		if val == nil {
			var of *fieldJSON
			if idx >= 0 {
				of = v.items[idx].field(p.from)
			}
			if of == nil || of.Level != LevelSecret {
				return ErrItemChanged // unreachable at an unchanged version
			}
			if val, err = openField(v.vdk, v.hdr.VaultID, &v.items[idx], of); err != nil {
				return err
			}
			opened = true
		}
		if p.check {
			err = ValidateValue(f.Kind, val, f.FileName)
		}
		if err == nil {
			if f.Level == LevelPlain {
				f.Value = bytes.Clone(val)
			} else {
				err = sealField(v.vdk, v.hdr.VaultID, &rec, f, val)
			}
		}
		if opened {
			secmem.Wipe(val)
		}
		if err != nil {
			return fmt.Errorf("field %q: %w", f.Name, err)
		}
	}
	if err := v.checkFileTotal(idx, &rec); err != nil {
		return err
	}
	if idx >= 0 {
		v.items[idx] = rec
	} else {
		v.items = append(v.items, rec)
	}
	v.dirty, v.structural = true, true
	return nil
}

// ---- Put ----

// fieldSrc is where a field of a prepared record gets its value.
type fieldSrc struct {
	val       []byte // owned copy, or nil: from the field named from
	from      string
	fromLevel Level
	check     bool // validate the value against the field's (new) kind
	size      int  // the value's length, from lengths only; -1: in the old blob
}

// putPlan is the snapshot PreparePut takes under v.mu.
type putPlan struct {
	c       *Change
	srcs    []fieldSrc // aligned with c.rec.Fields
	vaultID []byte
	// old: a copy of the item's lock when the change rewrites it (nil:
	// none, or kept as is); oldFields: the item's field records then.
	old       *lockJSON
	oldFields []fieldJSON
	newLock   bool // create a lock with the new lock password
}

func (p *putPlan) wipe() {
	for i := range p.srcs {
		secmem.Wipe(p.srcs[i].val)
		p.srcs[i].val = nil
	}
	p.c.Discard()
}

// lockedKnown returns the entries of the record's locked fields if all
// their values are known (ok false if one comes from the old blob).
func (p *putPlan) lockedKnown() (es []lockEntry, ok bool) {
	for i := range p.c.rec.Fields {
		f := &p.c.rec.Fields[i]
		if f.Level != LevelLocked {
			continue
		}
		if p.srcs[i].val == nil {
			return nil, false
		}
		es = append(es, lockEntry{name: f.Name, kind: f.Kind, fileName: f.FileName, value: p.srcs[i].val})
	}
	return es, true
}

// PreparePut prepares Put of it with values (see Put) for ApplyChange.
//
// Item lock: lockPass is needed when the change touches the item's lock
// (TouchesLock); the blob is then rewritten with the same salt and
// parameters at lock version+1, or dropped if no field stays locked.
// newLockPass is needed when the final item has locked fields and no lock
// yet (a new item, or an existing one whose field is raised to locked): a
// lock is created with a new salt, the parameters kdf and lock version 1.
// A missing password is ErrLockPasswordNeeded, a wrong one
// ErrWrongLockPassword; newLockPass is refused if the item already has a
// lock or no field is locked. Everything that needs no secret is checked
// before any key is derived, including the blob size when it is known.
func (v *Vault) PreparePut(it Item, values map[string][]byte, lockPass, newLockPass []byte, kdf LockKDF) (*Change, error) {
	return v.PreparePutFrom(it, PlainLock(values, lockPass, newLockPass), kdf)
}

// PreparePutFrom is PreparePut with the values and lock passwords from
// src. They are taken twice, each time for one CPU step and never while
// waiting for v.mu: under v.mu once it is held (the checks; the values
// are copied into the plan), then, if the item lock needs a password,
// without it for the key derivation.
func (v *Vault) PreparePutFrom(it Item, src LockSource, kdf LockKDF) (*Change, error) {
	var p *putPlan
	v.lock()
	err := src(func(values map[string][]byte, lockPass, newLockPass []byte) error {
		var err error
		p, err = v.planPutLocked(it, values, lockPass, newLockPass, kdf)
		return err
	})
	v.unlock()
	if err != nil {
		if p != nil {
			p.wipe()
		}
		return nil, err
	}
	return p.finishFrom(src, kdf, v.alive)
}

// finishFrom runs finish with the lock passwords from src (one step, after
// alive), or without them when the item lock needs no derivation.
func (p *putPlan) finishFrom(src LockSource, kdf LockKDF, alive func() error) (c *Change, err error) {
	if p.old == nil && !p.newLock {
		return p.finish(nil, nil, kdf)
	}
	err = src(func(_ map[string][]byte, lockPass, newLockPass []byte) error {
		if err := call(alive); err != nil {
			return err
		}
		var err error
		c, err = p.finish(lockPass, newLockPass, kdf) // wipes p on error
		return err
	})
	if err != nil {
		p.wipe() // idempotent
		return nil, err
	}
	return c, nil
}

// CheckPut runs the checks of PreparePut that need no secret (none is
// opened, validated or derived): for callers that must refuse a change
// before asking for presence. PreparePut runs them again. Errors are those
// of PreparePut, ErrLockPasswordNeeded included; sizes (the lock blob and
// the vault's file total) are judged from lengths. What PreparePut and
// ApplyChange can still refuse afterwards needs a secret: a wrong lock
// password, a blob that does not match its fields, a kept secret or
// locked value that fails its new kind, and sizes that depend on values
// inside an existing lock blob.
func (v *Vault) CheckPut(it Item, values map[string][]byte, lockPass, newLockPass []byte, kdf LockKDF) error {
	v.lock()
	defer v.unlock()
	_, _, err := v.checkPutLocked(it, values, lockPass, newLockPass, kdf)
	return err
}

// planPutLocked checks a Put and takes its snapshot. Caller holds v.mu.
func (v *Vault) planPutLocked(it Item, values map[string][]byte, lockPass, newLockPass []byte, kdf LockKDF) (*putPlan, error) {
	p, old, err := v.checkPutLocked(it, values, lockPass, newLockPass, kdf)
	if err != nil {
		return nil, err
	}
	c := p.c

	// The snapshot: copies of the known values, and the secret values that
	// go into a new blob (the VDK never leaves v.mu).
	p.vaultID = slices.Clone(v.hdr.VaultID)
	ok := false
	defer func() {
		if !ok {
			p.wipe()
		}
	}()
	for i, f := range it.Fields {
		s := &p.srcs[i]
		if nv, has := values[f.Name]; has {
			s.val = bytes.Clone(nv)
			continue
		}
		of := old.field(s.from)
		switch {
		case s.fromLevel == LevelPlain:
			s.val = bytes.Clone(of.Value)
		case s.fromLevel == LevelSecret && f.Level == LevelLocked:
			val, err := openField(v.vdk, v.hdr.VaultID, old, of)
			if err != nil {
				return nil, err
			}
			s.val = val
		}
	}
	// Kept values entering a new blob are judged before any derivation.
	if p.newLock || p.old != nil {
		for i := range c.rec.Fields {
			f, s := &c.rec.Fields[i], &p.srcs[i]
			if f.Level == LevelLocked && s.val != nil && s.check {
				if err := ValidateValue(f.Kind, s.val, f.FileName); err != nil {
					return nil, fmt.Errorf("field %q: %w", f.Name, err)
				}
				s.check = false
			}
		}
	}
	ok = true
	return p, nil
}

// checkPutLocked makes the checks of a Put that need no secret and returns
// the plan without values, and the current record (nil: a new item).
// Caller holds v.mu.
func (v *Vault) checkPutLocked(it Item, values map[string][]byte, lockPass, newLockPass []byte, kdf LockKDF) (*putPlan, *itemJSON, error) {
	if v.dead() {
		return nil, nil, ErrClosed
	}
	if it.Name == "" || !it.Type.valid() {
		return nil, nil, errors.New("vault: item needs a name and a valid type")
	}
	if len(it.Name) > MaxNameLen {
		return nil, nil, fmt.Errorf("vault: item name is %d bytes (limit %d)", len(it.Name), MaxNameLen)
	}
	if it.Policy.Mode == "" {
		it.Policy.Mode = PolicyConfirm
	}
	if err := it.Policy.validate(); err != nil {
		return nil, nil, fmt.Errorf("vault: %w", err)
	}
	if err := checkPolicyType(it.Policy, it.Type); err != nil {
		return nil, nil, err
	}
	if err := checkFieldList(it.Fields, values); err != nil {
		return nil, nil, err
	}
	idx := -1
	if it.ID != "" {
		if idx = v.findID(it.ID); idx < 0 {
			return nil, nil, ErrNotFound
		}
	}
	for i := range v.items {
		if i != idx && v.items[i].Name == it.Name {
			return nil, nil, ErrExists
		}
	}
	t := now().UTC()
	c := &Change{isNew: idx < 0, rec: itemJSON{
		ID: it.ID, Name: it.Name, Type: it.Type, Tags: slices.Clone(it.Tags),
		Policy: it.Policy, AppUnlock: it.AppUnlock, Version: 1, Created: t, Updated: t,
	}}
	var old *itemJSON
	var cur Item
	if idx >= 0 {
		old = &v.items[idx]
		cur = old.public()
		c.base = old.Version
		c.rec.Version = old.Version + 1
		c.rec.Created = old.Created
	} else {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, nil, err
		}
		c.rec.ID = hex.EncodeToString(id)
	}

	// Field records and value sources, checked without any secret.
	p := &putPlan{c: c, srcs: make([]fieldSrc, len(it.Fields))}
	c.rec.Fields = make([]fieldJSON, len(it.Fields))
	finalLocked := false
	for i, f := range it.Fields {
		fj := fieldJSON{Name: f.Name, Kind: f.Kind, Level: f.Level, FileName: f.FileName}
		var of *fieldJSON
		if old != nil {
			of = old.field(fieldSource(f))
		}
		if f.Kind == KindFile && fj.FileName == "" && of != nil && of.Kind == KindFile {
			fj.FileName = of.FileName // a kept file keeps its name
		}
		if nv, ok := values[f.Name]; ok {
			if err := ValidateValue(f.Kind, nv, fj.FileName); err != nil {
				return nil, nil, fmt.Errorf("field %q: %w", f.Name, err)
			}
			p.srcs[i].size = len(nv)
		} else {
			switch {
			case old == nil && f.From != "":
				return nil, nil, fmt.Errorf("vault: field %q: From needs an existing item", f.Name)
			case of == nil:
				return nil, nil, fmt.Errorf("vault: field %q has no value", f.Name)
			}
			changed := of.Kind != f.Kind || f.FileName != "" && f.FileName != of.FileName
			if !changed && f.Kind == KindFile && fj.FileName == "" {
				return nil, nil, fmt.Errorf("field %q: vault: invalid file name", f.Name)
			}
			if changed && of.Level == LevelPlain {
				if err := ValidateValue(f.Kind, of.Value, fj.FileName); err != nil {
					return nil, nil, fmt.Errorf("field %q: %w", f.Name, err)
				}
			}
			p.srcs[i] = fieldSrc{from: of.Name, fromLevel: of.Level, check: changed && of.Level != LevelPlain}
			switch of.Level {
			case LevelPlain:
				p.srcs[i].size = len(of.Value)
			case LevelSecret:
				p.srcs[i].size = max(len(of.Sealed)-gcmOverhead, 0)
			default:
				p.srcs[i].size = -1
			}
		}
		finalLocked = finalLocked || f.Level == LevelLocked
		c.rec.Fields[i] = fj
	}

	// The item lock.
	hasLock := old != nil && old.Lock != nil
	touches := TouchesLock(cur, it, values)
	switch {
	case newLockPass != nil && hasLock:
		return nil, nil, errItemHasLock
	case newLockPass != nil && !finalLocked:
		return nil, nil, errors.New("vault: a new item lock password needs locked fields")
	case hasLock && touches:
		if err := checkGivenLockPassword(lockPass); err != nil {
			return nil, nil, err
		}
		l := *old.Lock
		l.Salt, l.Blob = slices.Clone(l.Salt), slices.Clone(l.Blob)
		p.old, p.oldFields = &l, slices.Clone(old.Fields)
	case hasLock:
		l := *old.Lock
		l.Salt, l.Blob = slices.Clone(l.Salt), slices.Clone(l.Blob)
		c.rec.Lock = &l // untouched: kept byte for byte
	case finalLocked:
		if newLockPass == nil {
			return nil, nil, ErrLockPasswordNeeded
		}
		if err := CheckLockPassword(newLockPass, nil); err != nil {
			return nil, nil, err
		}
		if !kdf.valid() {
			return nil, nil, errLockKDF
		}
		p.newLock = true
	}
	if err := v.checkPutSizesLocked(p, old); err != nil {
		return nil, nil, err
	}
	return p, old, nil
}

// checkPutSizesLocked judges the sizes of a planned Put from lengths only:
// the new lock blob (MaxLockBlob) when every locked value's size is known
// (always for a new lock), and the vault's file total (MaxVaultFiles)
// when the item's file bytes are known. What depends on values inside the
// old blob is judged after it is opened (finish, ApplyChange). Caller
// holds v.mu.
func (v *Vault) checkPutSizesLocked(p *putPlan, old *itemJSON) error {
	rec := &p.c.rec
	blob := -1 // the item's lock blob size; -1: unknown
	switch {
	case rec.Lock != nil:
		blob = len(rec.Lock.Blob) // kept as is
	case p.newLock || p.old != nil:
		n, nLocked := 3, 0
		for i := range rec.Fields {
			f := &rec.Fields[i]
			if f.Level != LevelLocked {
				continue
			}
			if p.srcs[i].size < 0 {
				n = -1
				break
			}
			nLocked++
			n += 2 + len(f.Name) + 2 + len(f.Kind) + 2 + len(f.FileName) + 4 + p.srcs[i].size
		}
		switch {
		case n < 0:
		case nLocked == 0:
			blob = 0 // the lock is dropped
		default:
			if err := checkLockBlobSize(n); err != nil {
				return err
			}
			blob = n + gcmOverhead
		}
	}
	files, lockedFile := 0, false
	for i := range rec.Fields {
		f := &rec.Fields[i]
		switch {
		case f.Kind != KindFile:
		case f.Level == LevelLocked:
			lockedFile = true
		case p.srcs[i].size < 0:
			return nil // a value from the old blob: ApplyChange judges it
		default:
			files += p.srcs[i].size
		}
	}
	if lockedFile {
		if blob < 0 {
			return nil
		}
		files += blob
	}
	idx := -1
	if old != nil {
		idx = v.findID(old.ID)
	}
	return v.checkFileBytes(idx, files)
}

// finish runs the item-lock crypto of a planned Put without v.mu and
// returns the Change.
func (p *putPlan) finish(lockPass, newLockPass []byte, kdf LockKDF) (_ *Change, err error) {
	defer func() {
		if err != nil {
			p.wipe()
		}
	}()
	c := p.c
	rec := &c.rec
	if p.old != nil || p.newLock {
		if lockDeriveHook != nil {
			lockDeriveHook()
		}
		var key []byte
		defer func() { secmem.Wipe(key) }()
		lock := &lockJSON{Version: 1, KDF: kdf}
		if p.old != nil {
			key = deriveLockKey(lockPass, p.old.Salt, p.old.KDF)
			plain, es, err := openLock(key, p.vaultID, rec.ID, p.old, p.oldFields)
			if err != nil {
				return nil, err
			}
			byName := make(map[string][]byte, len(es))
			for _, e := range es {
				byName[e.name] = e.value
			}
			for i := range p.srcs {
				if s := &p.srcs[i]; s.val == nil && s.fromLevel == LevelLocked {
					s.val = bytes.Clone(byName[s.from])
				}
			}
			secmem.Wipe(plain)
			lock.Salt, lock.KDF, lock.Version = p.old.Salt, p.old.KDF, p.old.Version+1
		}
		for i := range rec.Fields {
			f, s := &rec.Fields[i], &p.srcs[i]
			if s.fromLevel == LevelLocked && s.check {
				if err := ValidateValue(f.Kind, s.val, f.FileName); err != nil {
					return nil, fmt.Errorf("field %q: %w", f.Name, err)
				}
				s.check = false
			}
		}
		es, known := p.lockedKnown()
		if !known {
			return nil, formatErr("item lock blob lacks a locked field")
		}
		if len(es) == 0 {
			rec.Lock = nil // no field stays locked
		} else {
			plain := encodeLockPlain(es)
			defer secmem.Wipe(plain)
			if err := checkLockBlobSize(len(plain)); err != nil {
				return nil, err
			}
			if p.newLock {
				if lock.Salt, err = newLockSalt(); err != nil {
					return nil, err
				}
				key = deriveLockKey(newLockPass, lock.Salt, kdf)
			}
			if lock.Blob, err = sym.Seal(key, plain, lockAAD(p.vaultID, rec.ID, lock.Version)); err != nil {
				return nil, err
			}
			rec.Lock = lock
		}
	}
	// Hand the values over: plain ones into the record, secret ones (and
	// kept secret ones, opened under v.mu by ApplyChange) to pending.
	for i := range rec.Fields {
		f, s := &rec.Fields[i], &p.srcs[i]
		switch {
		case f.Level == LevelLocked:
			secmem.Wipe(s.val)
		case s.val != nil && f.Level == LevelPlain && !s.check:
			f.Value = s.val
		default:
			c.pending = append(c.pending, pendingValue{field: i, val: s.val, from: s.from, check: s.check})
		}
		s.val = nil
	}
	return c, nil
}

// Put adds an item (empty ID) or updates the item with it.ID, bumping its
// Version. it.Fields is the item's complete ordered field list: a field not
// listed is removed. Each field's value is values[Name] if given (new
// values are checked with ValidateValue), else, on update, the current
// value of the field named From (or Name if From is ""), else Put fails.
// A values key that names no listed field is an error. Field.Value is
// ignored. Every secret field is sealed again at the new version. The
// caller keeps ownership of values. On error nothing changes.
//
// Limits: MaxFields fields with valid, unique names; file values count
// against MaxVaultFiles across the vault.
//
// Put is PreparePut without lock passwords followed by ApplyChange: a
// change that touches an item lock, or creates one, is
// ErrLockPasswordNeeded; one that raced another change of the item is
// ErrItemChanged.
func (v *Vault) Put(it Item, values map[string][]byte) error {
	c, err := v.PreparePut(it, values, nil, nil, DefaultLockKDF())
	if err != nil {
		return err
	}
	return v.ApplyChange(c)
}

// ---- lock operations ----

// itemAtLocked returns the item with id at version. Caller holds v.mu.
func (v *Vault) itemAtLocked(id string, version uint64) (*itemJSON, error) {
	if v.dead() {
		return nil, ErrClosed
	}
	i := v.findID(id)
	if i < 0 {
		return nil, ErrNotFound
	}
	if v.items[i].Version != version {
		return nil, ErrItemChanged
	}
	return &v.items[i], nil
}

// PrepareLockSet prepares locking the named fields of the item with id at
// version under a new lock (newPass, kdf; lock version 1, a new salt). The
// fields must exist and the item must have no lock yet (else: change it).
func (v *Vault) PrepareLockSet(id string, version uint64, fields []string, newPass []byte, kdf LockKDF) (*Change, error) {
	return v.PrepareLockSetFrom(id, version, fields, PlainLock(nil, nil, newPass), kdf)
}

// PrepareLockSetFrom is PrepareLockSet with the new password from src
// (its newLockPass), taken as in PreparePutFrom.
func (v *Vault) PrepareLockSetFrom(id string, version uint64, fields []string, src LockSource, kdf LockKDF) (*Change, error) {
	v.lock()
	p, err := func() (*putPlan, error) {
		old, err := v.itemAtLocked(id, version)
		if err != nil {
			return nil, err
		}
		if old.Lock != nil {
			return nil, errItemHasLock
		}
		if len(fields) == 0 {
			return nil, errors.New("vault: name the fields to lock")
		}
		it := old.public()
		for _, name := range fields {
			j := slices.IndexFunc(it.Fields, func(f Field) bool { return f.Name == name })
			if j < 0 {
				return nil, fmt.Errorf("vault: the item has no field %q", name)
			}
			if it.Fields[j].Level == LevelLocked {
				return nil, fmt.Errorf("vault: field %q is named twice", name)
			}
			it.Fields[j].Level = LevelLocked
		}
		var p *putPlan
		err = src(func(_ map[string][]byte, _, newPass []byte) error {
			var err error
			p, err = v.planPutLocked(it, nil, nil, newPass, kdf)
			return err
		})
		return p, err
	}()
	v.unlock()
	if err != nil {
		return nil, err
	}
	return p.finishFrom(src, kdf, v.alive)
}

// PrepareLockRemove prepares removing the lock of the item with id at
// version (pass is its lock password): every locked field becomes secret.
func (v *Vault) PrepareLockRemove(id string, version uint64, pass []byte) (*Change, error) {
	return v.PrepareLockRemoveFrom(id, version, PlainLock(nil, pass, nil))
}

// PrepareLockRemoveFrom is PrepareLockRemove with the lock password from
// src (its lockPass), taken as in PreparePutFrom.
func (v *Vault) PrepareLockRemoveFrom(id string, version uint64, src LockSource) (*Change, error) {
	v.lock()
	p, err := func() (*putPlan, error) {
		old, err := v.itemAtLocked(id, version)
		if err != nil {
			return nil, err
		}
		if old.Lock == nil {
			return nil, errNoLock
		}
		it := old.public()
		for j := range it.Fields {
			if it.Fields[j].Level == LevelLocked {
				it.Fields[j].Level = LevelSecret
			}
		}
		var p *putPlan
		err = src(func(_ map[string][]byte, pass, _ []byte) error {
			var err error
			p, err = v.planPutLocked(it, nil, pass, nil, DefaultLockKDF())
			return err
		})
		return p, err
	}()
	v.unlock()
	if err != nil {
		return nil, err
	}
	return p.finishFrom(src, DefaultLockKDF(), v.alive)
}

// PrepareLockChange prepares changing the lock password of the item with
// id at version from oldPass to newPass (CheckLockPassword): the locked
// fields are sealed again under a new salt, the parameters kdf and lock
// version+1.
func (v *Vault) PrepareLockChange(id string, version uint64, oldPass, newPass []byte, kdf LockKDF) (*Change, error) {
	return v.PrepareLockChangeFrom(id, version, PlainLock(nil, oldPass, newPass), kdf)
}

// PrepareLockChangeFrom is PrepareLockChange with the passwords from src
// (lockPass, newLockPass), taken twice for one CPU step each: the checks
// before v.mu is waited for (the copy is gone by then), the derivations
// after the item was read.
func (v *Vault) PrepareLockChangeFrom(id string, version uint64, src LockSource, kdf LockKDF) (_ *Change, err error) {
	if err := src(func(_ map[string][]byte, oldPass, newPass []byte) error {
		if err := checkGivenLockPassword(oldPass); err != nil {
			return err
		}
		return CheckLockPassword(newPass, oldPass)
	}); err != nil {
		return nil, err
	}
	if !kdf.valid() {
		return nil, errLockKDF
	}
	v.lock()
	c, old, vaultID, err := func() (*Change, lockJSON, []byte, error) {
		o, err := v.itemAtLocked(id, version)
		if err != nil {
			return nil, lockJSON{}, nil, err
		}
		if o.Lock == nil {
			return nil, lockJSON{}, nil, errNoLock
		}
		c := &Change{base: o.Version, rec: *o}
		c.rec.Tags = slices.Clone(o.Tags)
		c.rec.Fields = slices.Clone(o.Fields)
		c.rec.Version, c.rec.Updated = o.Version+1, now().UTC()
		for i := range c.rec.Fields {
			f := &c.rec.Fields[i]
			switch f.Level {
			case LevelPlain:
				f.Value = slices.Clone(f.Value)
			case LevelSecret:
				f.Sealed = nil
				c.pending = append(c.pending, pendingValue{field: i, from: f.Name})
			}
		}
		l := *o.Lock
		l.Salt, l.Blob = slices.Clone(l.Salt), slices.Clone(l.Blob)
		return c, l, slices.Clone(v.hdr.VaultID), nil
	}()
	v.unlock()
	if err != nil {
		return nil, err
	}
	l := &lockJSON{KDF: kdf, Version: old.Version + 1}
	if l.Salt, err = newLockSalt(); err != nil {
		return nil, err
	}
	err = src(func(_ map[string][]byte, oldPass, newPass []byte) error {
		if err := v.alive(); err != nil {
			return err
		}
		if lockDeriveHook != nil {
			lockDeriveHook()
		}
		key := deriveLockKey(oldPass, old.Salt, old.KDF)
		plain, _, err := openLock(key, vaultID, c.rec.ID, &old, c.rec.Fields)
		secmem.Wipe(key)
		if err != nil {
			return err
		}
		defer secmem.Wipe(plain)
		if err := checkLockBlobSize(len(plain)); err != nil {
			return err
		}
		key = deriveLockKey(newPass, l.Salt, kdf)
		defer secmem.Wipe(key)
		l.Blob, err = sym.Seal(key, plain, lockAAD(vaultID, c.rec.ID, l.Version))
		return err
	})
	if err != nil {
		c.Discard()
		return nil, err
	}
	c.rec.Lock = l
	return c, nil
}

// RevealLocked returns the value of locked field field of the item with
// id at version, opened with its lock password pass, as a fresh slice the
// caller must wipe. The key is derived without v.mu and never kept.
func (v *Vault) RevealLocked(id string, version uint64, field string, pass []byte) ([]byte, error) {
	return v.RevealLockedFrom(id, version, field, PlainPass(pass))
}

// RevealLockedFrom is RevealLocked with the lock password from src, taken
// for the derivation only, after the item was read.
func (v *Vault) RevealLockedFrom(id string, version uint64, field string, src PassSource) (val []byte, err error) {
	v.lock()
	itemID, l, fields, vaultID, err := func() (string, lockJSON, []fieldJSON, []byte, error) {
		it, err := v.itemAtLocked(id, version)
		if err != nil {
			return "", lockJSON{}, nil, nil, err
		}
		f := it.field(field)
		switch {
		case f == nil:
			return "", lockJSON{}, nil, nil, ErrNoField
		case f.Level != LevelLocked || it.Lock == nil:
			return "", lockJSON{}, nil, nil, errNotLocked
		}
		l := *it.Lock
		l.Salt, l.Blob = slices.Clone(l.Salt), slices.Clone(l.Blob)
		return it.ID, l, slices.Clone(it.Fields), slices.Clone(v.hdr.VaultID), nil
	}()
	v.unlock()
	if err != nil {
		return nil, err
	}
	var plain []byte
	var es []lockEntry
	err = src(func(pass []byte) error {
		if err := checkGivenLockPassword(pass); err != nil {
			return err
		}
		if err := v.alive(); err != nil {
			return err
		}
		if lockDeriveHook != nil {
			lockDeriveHook()
		}
		key := deriveLockKey(pass, l.Salt, l.KDF)
		var err error
		plain, es, err = openLock(key, vaultID, itemID, &l, fields)
		secmem.Wipe(key)
		return err
	})
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(plain)
	for _, e := range es {
		if e.name == field {
			return bytes.Clone(e.value), nil
		}
	}
	return nil, ErrNoField // unreachable: the entries match the fields
}
