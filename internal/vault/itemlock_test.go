package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/hw/soft"
	"coffer/internal/secmem"
)

// testLockKDF is the cheapest accepted item-lock KDF, so tests run fast.
var testLockKDF = LockKDF{Memory: 8192, Time: 1, Threads: 1}

var (
	lockPw  = []byte("Tr0ub4dor&3 lock")
	lockPw2 = []byte("zebra-quartz-lamp")
)

const pinMark = "9731LOCKMARK"

// cardFields is a card whose pin is a password-kind field (so it can carry
// the distinctive marker) at level pinLevel.
func cardFields(pinLevel Level) []Field {
	return []Field{
		{Name: "cardholder", Kind: KindText, Level: LevelPlain},
		{Name: "number", Kind: KindCardNumber, Level: LevelSecret},
		{Name: "cvv", Kind: KindPIN, Level: LevelSecret},
		{Name: "pin", Kind: KindPassword, Level: pinLevel},
	}
}

func cardValues() map[string][]byte {
	return map[string][]byte{
		"cardholder": []byte("A Holder"),
		"number":     []byte("4111111111111111"),
		"cvv":        []byte("123"),
		"pin":        []byte(pinMark),
	}
}

// putLockedCard adds a card named name whose pin is locked under lockPw.
func putLockedCard(t *testing.T, v *Vault, name string) Item {
	t.Helper()
	c, err := v.PreparePut(Item{Name: name, Type: TypeCard, Fields: cardFields(LevelLocked)}, cardValues(), nil, lockPw, testLockKDF)
	if err != nil {
		t.Fatalf("PreparePut %s: %v", name, err)
	}
	if err := v.ApplyChange(c); err != nil {
		t.Fatalf("ApplyChange %s: %v", name, err)
	}
	return mustGet(t, v, name)
}

func apply(t *testing.T, v *Vault, c *Change, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := v.ApplyChange(c); err != nil {
		t.Fatalf("ApplyChange: %v", err)
	}
}

func revealLocked(t *testing.T, v *Vault, it Item, field string, pw []byte) string {
	t.Helper()
	s, err := v.RevealLocked(it.ID, it.Version, field, pw)
	if err != nil {
		t.Fatalf("RevealLocked %s: %v", field, err)
	}
	defer secmem.Wipe(s)
	return string(s)
}

// lockRec returns a copy of the stored lock of item id.
func lockRec(t *testing.T, v *Vault, id string) lockJSON {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	i := v.findID(id)
	if i < 0 || v.items[i].Lock == nil {
		t.Fatalf("item %s has no lock", id)
	}
	l := *v.items[i].Lock
	l.Salt, l.Blob = bytes.Clone(l.Salt), bytes.Clone(l.Blob)
	return l
}

// countDerives counts item-lock derivations for the rest of the test.
func countDerives(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	lockDeriveHook = func() { n.Add(1) }
	t.Cleanup(func() { lockDeriveHook = nil })
	return &n
}

func TestDefaultLockKDF(t *testing.T) {
	if k := DefaultLockKDF(); k != (LockKDF{Memory: 262144, Time: 4, Threads: 4}) {
		t.Fatalf("DefaultLockKDF = %+v", k)
	}
}

func TestCheckLockPassword(t *testing.T) {
	cases := []struct {
		pw, old []byte
		ok      bool
	}{
		{[]byte("short"), nil, false},
		{[]byte(strings.Repeat("é", 11)), nil, false},
		{[]byte(strings.Repeat("é", 12)), nil, true},
		{bytes.Repeat([]byte("a"), MaxLockPassword), nil, true},
		{bytes.Repeat([]byte("a"), MaxLockPassword+1), nil, false},
		{lockPw, bytes.Clone(lockPw), false},
		{lockPw, lockPw2, true},
	}
	for i, c := range cases {
		err := CheckLockPassword(c.pw, c.old)
		if (err == nil) != c.ok {
			t.Fatalf("case %d: %v", i, err)
		}
		if err != nil && strings.Contains(err.Error(), string(c.pw)) {
			t.Fatalf("case %d: the error echoes the password", i)
		}
	}
}

func TestLockSetRevealRoundTrip(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Put(Item{Name: "card", Type: TypeCard, Fields: cardFields(LevelSecret)}, cardValues()); err != nil {
		t.Fatal(err)
	}
	it := mustGet(t, v, "card")
	c, err := v.PrepareLockSet(it.ID, it.Version, []string{"pin"}, lockPw, testLockKDF)
	apply(t, v, c, err)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	for _, vv := range []*Vault{v, e.open(t, pass)} {
		it := mustGet(t, vv, "card")
		f, _ := it.Field("pin")
		if f.Level != LevelLocked || f.Value != nil {
			t.Fatalf("pin field %+v", f)
		}
		if it.Lock == nil || it.Lock.Version != 1 || it.Lock.KDF != testLockKDF || it.Version != 2 {
			t.Fatalf("lock %+v version %d", it.Lock, it.Version)
		}
		if _, err := vv.RevealField(it.ID, "pin"); !errors.Is(err, ErrFieldLocked) {
			t.Fatalf("RevealField(pin): %v", err)
		}
		if got := revealLocked(t, vv, it, "pin", lockPw); got != pinMark {
			t.Fatalf("RevealLocked = %q", got)
		}
		if _, err := vv.RevealLocked(it.ID, it.Version, "pin", lockPw2); !errors.Is(err, ErrWrongLockPassword) {
			t.Fatalf("wrong password: %v", err)
		}
		if got := reveal(t, vv, it.ID, "number"); got != "4111111111111111" {
			t.Fatalf("number = %q", got)
		}
	}
	// Lock-set refusals: an item with a lock, an unknown field, a stale version.
	it = mustGet(t, v, "card")
	if _, err := v.PrepareLockSet(it.ID, it.Version, []string{"cvv"}, lockPw, testLockKDF); err == nil || !strings.Contains(err.Error(), "change") {
		t.Fatalf("lock-set on a locked item: %v", err)
	}
	if err := v.Put(Item{Name: "card2", Type: TypeCard, Fields: cardFields(LevelSecret)}, cardValues()); err != nil {
		t.Fatal(err)
	}
	it2 := mustGet(t, v, "card2")
	if _, err := v.PrepareLockSet(it2.ID, it2.Version, []string{"nope"}, lockPw, testLockKDF); err == nil {
		t.Fatal("lock-set of a missing field accepted")
	}
	if _, err := v.PrepareLockSet(it2.ID, it2.Version+1, []string{"pin"}, lockPw, testLockKDF); !errors.Is(err, ErrItemChanged) {
		t.Fatalf("stale lock-set: %v", err)
	}
	if _, err := v.PrepareLockSet(it2.ID, it2.Version, []string{"pin"}, []byte("too short"), testLockKDF); err == nil {
		t.Fatal("short lock password accepted")
	}
	if _, err := v.PrepareLockSet(it2.ID, it2.Version, []string{"pin"}, lockPw, LockKDF{Memory: 1, Time: 1, Threads: 1}); err == nil {
		t.Fatal("out-of-range lock KDF accepted")
	}
}

func TestLockedFieldAbsentFromBody(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putLockedCard(t, v, "card")
	var plain []byte
	bodyPlainHook = func(b []byte) { plain = bytes.Clone(b) }
	t.Cleanup(func() { bodyPlainHook = nil })
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if plain == nil {
		t.Fatal("body hook not called")
	}
	var b body
	if err := decodeStrict(plain, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Items) != 1 {
		t.Fatalf("items %d", len(b.Items))
	}
	pin := b.Items[0].field("pin")
	if pin == nil || pin.Level != LevelLocked || pin.Value != nil || pin.Sealed != nil {
		t.Fatalf("pin record %+v", pin)
	}
	if b.Items[0].Lock == nil || len(b.Items[0].Lock.Blob) == 0 {
		t.Fatal("no lock blob in the body")
	}
	for _, m := range []string{pinMark, base64.StdEncoding.EncodeToString([]byte(pinMark)), base64.StdEncoding.EncodeToString([]byte(pinMark))[:12]} {
		if bytes.Contains(plain, []byte(m)) {
			t.Fatalf("body plaintext contains %q", m)
		}
	}
}

func TestLockBlobBoundToItem(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	a := putLockedCard(t, v, "a")
	b := putLockedCard(t, v, "b")
	la := lockRec(t, v, a.ID)
	v.mu.Lock()
	v.items[v.findID(b.ID)].Lock = &la
	v.mu.Unlock()
	if _, err := v.RevealLocked(b.ID, b.Version, "pin", lockPw); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("moved blob: %v", err)
	}
	if got := revealLocked(t, v, a, "pin", lockPw); got != pinMark {
		t.Fatal("original blob no longer opens")
	}
}

// FR-8 (ledger T3): the blob's AAD binds the vault ID, so a blob moved
// into another vault under the same item ID (here: the same vault with
// another ID, the only input that differs) does not open.
func TestLockBlobBoundToVault(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	a := putLockedCard(t, v, "a")
	v.mu.Lock()
	id := v.hdr.VaultID
	other := bytes.Clone(id)
	other[0] ^= 0xff
	v.hdr.VaultID = other
	v.mu.Unlock()
	if _, err := v.RevealLocked(a.ID, a.Version, "pin", lockPw); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("blob under another vault id: %v", err)
	}
	v.mu.Lock()
	v.hdr.VaultID = id
	v.mu.Unlock()
	if got := revealLocked(t, v, a, "pin", lockPw); got != pinMark {
		t.Fatal("blob no longer opens in its own vault")
	}
}

func TestLockBlobBoundToVersion(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	a := putLockedCard(t, v, "a")
	v.mu.Lock()
	v.items[v.findID(a.ID)].Lock.Version++
	v.mu.Unlock()
	if _, err := v.RevealLocked(a.ID, a.Version, "pin", lockPw); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("bumped lock version: %v", err)
	}
}

func TestLockDescriptorTamperDetected(t *testing.T) {
	twoLocked := func() []Field {
		f := cardFields(LevelLocked)
		f[2].Level = LevelLocked // cvv
		return f
	}
	cases := map[string]struct {
		edit  func(fs []fieldJSON) []fieldJSON
		field string
	}{
		"rename": {func(fs []fieldJSON) []fieldJSON { fs[3].Name = "pin2"; return fs }, "pin2"},
		"reorder": {func(fs []fieldJSON) []fieldJSON {
			fs[2], fs[3] = fs[3], fs[2]
			return fs
		}, "pin"},
		"drop": {func(fs []fieldJSON) []fieldJSON { return slices.Delete(fs, 2, 3) }, "pin"},
		"kind": {func(fs []fieldJSON) []fieldJSON { fs[3].Kind = KindText; return fs }, "pin"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, soft.NewNone())
			v, _ := e.create(t)
			cc, err := v.PreparePut(Item{Name: "card", Type: TypeCard, Fields: twoLocked()}, cardValues(), nil, lockPw, testLockKDF)
			apply(t, v, cc, err)
			it := mustGet(t, v, "card")
			v.mu.Lock()
			rec := &v.items[v.findID(it.ID)]
			rec.Fields = c.edit(slices.Clone(rec.Fields))
			v.mu.Unlock()
			if _, err := v.RevealLocked(it.ID, it.Version, c.field, lockPw); !errors.Is(err, ErrFormat) {
				t.Fatalf("RevealLocked after %s: %v", name, err)
			}
		})
	}
}

func TestLockChange(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	before := lockRec(t, v, it.ID)
	if _, err := v.PrepareLockChange(it.ID, it.Version, lockPw, bytes.Clone(lockPw), testLockKDF); err == nil {
		t.Fatal("new == old accepted")
	}
	if _, err := v.PrepareLockChange(it.ID, it.Version, lockPw, []byte(strings.Repeat("é", 11)), testLockKDF); err == nil {
		t.Fatal("11 runes accepted")
	}
	if _, err := v.PrepareLockChange(it.ID, it.Version, lockPw2, []byte(strings.Repeat("x", 20)), testLockKDF); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong old password: %v", err)
	}
	newPw := []byte(strings.Repeat("é", 12))
	c, err := v.PrepareLockChange(it.ID, it.Version, lockPw, newPw, testLockKDF)
	apply(t, v, c, err)
	it = mustGet(t, v, "card")
	after := lockRec(t, v, it.ID)
	if bytes.Equal(after.Salt, before.Salt) || after.Version != before.Version+1 {
		t.Fatalf("salt changed %v, version %d -> %d", !bytes.Equal(after.Salt, before.Salt), before.Version, after.Version)
	}
	if _, err := v.RevealLocked(it.ID, it.Version, "pin", lockPw); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("old password after change: %v", err)
	}
	if got := revealLocked(t, v, it, "pin", newPw); got != pinMark {
		t.Fatalf("new password reveals %q", got)
	}
	if got := reveal(t, v, it.ID, "cvv"); got != "123" {
		t.Fatalf("cvv = %q", got)
	}
}

func TestLockRemoveFallsBackToSecret(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	if _, err := v.PrepareLockRemove(it.ID, it.Version, lockPw2); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := v.PrepareLockRemove(it.ID, it.Version, nil); !errors.Is(err, ErrLockPasswordNeeded) {
		t.Fatalf("no password: %v", err)
	}
	c, err := v.PrepareLockRemove(it.ID, it.Version, lockPw)
	apply(t, v, c, err)
	it = mustGet(t, v, "card")
	if f, _ := it.Field("pin"); f.Level != LevelSecret || it.Lock != nil {
		t.Fatalf("pin %+v lock %+v", f, it.Lock)
	}
	if got := reveal(t, v, it.ID, "pin"); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := reveal(t, v, mustGet(t, e.open(t, pass), "card").ID, "pin"); got != pinMark {
		t.Fatalf("pin after reopen = %q", got)
	}
}

func TestPutTouchingLockNeedsPassword(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	l0 := lockRec(t, v, it.ID)
	n := countDerives(t)

	// A plain edit needs no password and keeps the blob byte for byte.
	if err := v.Put(it, map[string][]byte{"cardholder": []byte("B Holder")}); err != nil {
		t.Fatalf("plain edit: %v", err)
	}
	it = mustGet(t, v, "card")
	if l := lockRec(t, v, it.ID); !bytes.Equal(l.Blob, l0.Blob) || l.Version != l0.Version {
		t.Fatal("a plain edit rewrote the lock")
	}
	if n.Load() != 0 {
		t.Fatal("a plain edit derived a lock key")
	}

	rename := it
	rename.Fields = slices.Clone(it.Fields)
	rename.Fields[3].Name, rename.Fields[3].From = "pin2", "pin"
	retype := it
	retype.Type = TypeCustom
	touching := map[string]struct {
		it   Item
		vals map[string][]byte
	}{
		"value":  {it, map[string][]byte{"pin": []byte("1111LOCK")}},
		"rename": {rename, nil},
		"type":   {retype, nil},
	}
	for name, c := range touching {
		if err := v.CheckPut(c.it, c.vals, nil, nil, testLockKDF); !errors.Is(err, ErrLockPasswordNeeded) {
			t.Fatalf("CheckPut %s without a password: %v", name, err)
		}
		if err := v.CheckPut(c.it, c.vals, lockPw2, nil, testLockKDF); err != nil {
			t.Fatalf("CheckPut %s with a password: %v", name, err)
		}
		if err := v.Put(c.it, c.vals); !errors.Is(err, ErrLockPasswordNeeded) {
			t.Fatalf("%s without a password: %v", name, err)
		}
		if _, err := v.PreparePut(c.it, c.vals, lockPw2, nil, testLockKDF); !errors.Is(err, ErrWrongLockPassword) {
			t.Fatalf("%s with a wrong password: %v", name, err)
		}
	}
	if cur := mustGet(t, v, "card"); cur.Version != it.Version {
		t.Fatal("a refused put changed the item")
	}

	c, err := v.PreparePut(it, map[string][]byte{"pin": []byte("1111LOCK")}, lockPw, nil, testLockKDF)
	apply(t, v, c, err)
	it = mustGet(t, v, "card")
	l1 := lockRec(t, v, it.ID)
	if l1.Version != l0.Version+1 || !bytes.Equal(l1.Salt, l0.Salt) || l1.KDF != l0.KDF {
		t.Fatalf("value edit: lock %+v, was %+v", l1, l0)
	}
	if got := revealLocked(t, v, it, "pin", lockPw); got != "1111LOCK" {
		t.Fatalf("pin = %q", got)
	}

	rename = it
	rename.Fields = slices.Clone(it.Fields)
	rename.Fields[3].Name, rename.Fields[3].From = "pin2", "pin"
	c, err = v.PreparePut(rename, nil, lockPw, nil, testLockKDF)
	apply(t, v, c, err)
	it = mustGet(t, v, "card")
	if l := lockRec(t, v, it.ID); l.Version != l1.Version+1 {
		t.Fatalf("rename: lock version %d", l.Version)
	}
	if got := revealLocked(t, v, it, "pin2", lockPw); got != "1111LOCK" {
		t.Fatalf("pin2 = %q", got)
	}
	if got := reveal(t, v, it.ID, "number"); got != "4111111111111111" {
		t.Fatalf("number = %q", got)
	}

	// A new lock password for an item that already has a lock is refused.
	if _, err := v.PreparePut(it, nil, lockPw, lockPw2, testLockKDF); err == nil {
		t.Fatal("new lock password on a locked item accepted")
	}
}

func TestNewItemWithLockedFieldNeedsNewLock(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	n := countDerives(t)
	nl := Item{Name: "card", Type: TypeCard, Fields: cardFields(LevelLocked)}
	if err := v.Put(nl, cardValues()); !errors.Is(err, ErrLockPasswordNeeded) {
		t.Fatalf("Put of a new locked item: %v", err)
	}
	if _, err := v.PreparePut(nl, cardValues(), nil, []byte("too short"), testLockKDF); err == nil {
		t.Fatal("short new lock password accepted")
	}
	if _, err := v.PreparePut(Item{Name: "plain", Type: TypeCard, Fields: cardFields(LevelSecret)}, cardValues(), nil, lockPw, testLockKDF); err == nil {
		t.Fatal("new lock password without locked fields accepted")
	}
	if err := v.CheckPut(nl, cardValues(), nil, nil, testLockKDF); !errors.Is(err, ErrLockPasswordNeeded) {
		t.Fatalf("CheckPut without a new lock password: %v", err)
	}
	if err := v.CheckPut(nl, cardValues(), nil, lockPw, LockKDF{}); err == nil {
		t.Fatal("CheckPut accepted a zero lock KDF")
	}
	if err := v.CheckPut(nl, cardValues(), nil, lockPw, testLockKDF); err != nil {
		t.Fatalf("CheckPut with a new lock password: %v", err)
	}
	if n.Load() != 0 || len(v.Items()) != 0 {
		t.Fatal("a refused put or CheckPut derived or stored")
	}
	it := putLockedCard(t, v, "card")
	if it.Lock == nil || it.Lock.Version != 1 || it.Version != 1 {
		t.Fatalf("lock %+v version %d", it.Lock, it.Version)
	}
	if got := revealLocked(t, v, it, "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
}

// Ruling P4: raising a field of an existing unlocked item to locked takes
// the new lock password, as for a new item.
func TestPutRaisesExistingFieldToLocked(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Put(Item{Name: "card", Type: TypeCard, Fields: cardFields(LevelSecret)}, cardValues()); err != nil {
		t.Fatal(err)
	}
	it := mustGet(t, v, "card")
	raised := it
	raised.Fields = cardFields(LevelLocked)
	if err := v.Put(raised, nil); !errors.Is(err, ErrLockPasswordNeeded) {
		t.Fatalf("raise without a new lock password: %v", err)
	}
	c, err := v.PreparePut(raised, nil, nil, lockPw, testLockKDF)
	apply(t, v, c, err)
	it = mustGet(t, v, "card")
	if f, _ := it.Field("pin"); f.Level != LevelLocked || it.Lock == nil || it.Lock.Version != 1 {
		t.Fatalf("pin %+v lock %+v", f, it.Lock)
	}
	if got := revealLocked(t, v, it, "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
	if got := reveal(t, v, it.ID, "cvv"); got != "123" {
		t.Fatalf("cvv = %q", got)
	}
}

func TestPrepareDoesNotHoldVaultMutex(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	var calls atomic.Int32
	lockDeriveHook = func() {
		calls.Add(1)
		done := make(chan struct{})
		go func() { v.Items(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Items() blocked while an item-lock key was being derived")
		}
	}
	t.Cleanup(func() { lockDeriveHook = nil })
	it := putLockedCard(t, v, "card")
	revealLocked(t, v, it, "pin", lockPw)
	c, err := v.PrepareLockChange(it.ID, it.Version, lockPw, lockPw2, testLockKDF)
	apply(t, v, c, err)
	if calls.Load() != 3 {
		t.Fatalf("hook calls %d", calls.Load())
	}
}

func TestApplyChangeStale(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	c, err := v.PreparePut(it, map[string][]byte{"pin": []byte("2222LOCK")}, lockPw, nil, testLockKDF)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(it, map[string][]byte{"cardholder": []byte("C Holder")}); err != nil {
		t.Fatal(err)
	}
	mid := mustGet(t, v, "card")
	if err := v.ApplyChange(c); !errors.Is(err, ErrItemChanged) {
		t.Fatalf("stale apply: %v", err)
	}
	now := mustGet(t, v, "card")
	if now.Version != mid.Version || now.Plain("cardholder") != "C Holder" {
		t.Fatalf("stale apply changed the item: %+v", now)
	}
	if got := revealLocked(t, v, now, "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
	// A deleted item, and a change applied twice.
	c, err = v.PrepareLockRemove(now.ID, now.Version, lockPw)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(now.ID); err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyChange(c); !errors.Is(err, ErrItemChanged) {
		t.Fatalf("apply after delete: %v", err)
	}
	if err := v.ApplyChange(c); err == nil {
		t.Fatal("a change applied twice")
	}
}

// A Rekey between Prepare and Apply leaves the item version unchanged: the
// kept secret fields are opened under the current VDK at Apply.
func TestApplyChangeAfterRekey(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	c, err := v.PreparePut(it, map[string][]byte{"cardholder": []byte("D Holder")}, nil, nil, testLockKDF)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyChange(c); err != nil {
		t.Fatalf("apply after rekey: %v", err)
	}
	it = mustGet(t, v, "card")
	if got := reveal(t, v, it.ID, "number"); got != "4111111111111111" {
		t.Fatalf("number = %q", got)
	}
	if got := revealLocked(t, v, it, "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
}

func TestRekeyKeepsLockBlob(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedCard(t, v, "card")
	before := lockRec(t, v, it.ID)
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	after := lockRec(t, v, it.ID)
	if !bytes.Equal(before.Blob, after.Blob) || !bytes.Equal(before.Salt, after.Salt) || before.Version != after.Version {
		t.Fatal("Rekey changed the lock")
	}
	if got := revealLocked(t, v, mustGet(t, v, "card"), "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
}

func TestLockBlobSurvivesBackupRestore(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t)
	it := putLockedCard(t, v, "card")
	before := lockRec(t, v, it.ID)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	d := newEnv(t, soft.NewNone())
	r, err := Restore(snap.Data, rk, d.path, pass, d.be, d.ctr)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	defer r.Close()
	rit := mustGet(t, r, "card")
	if after := lockRec(t, r, rit.ID); !bytes.Equal(before.Blob, after.Blob) || !bytes.Equal(before.Salt, after.Salt) {
		t.Fatal("the restored blob differs")
	}
	if got := revealLocked(t, r, rit, "pin", lockPw); got != pinMark {
		t.Fatalf("pin = %q", got)
	}
}

// Ruling P3: a lock blob over MaxLockBlob is refused at Prepare, with a
// clear error, before any key is derived when the sizes are known.
func TestLockBlobTooLargeRefused(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	n := countDerives(t)
	big := bytes.Repeat([]byte("f"), 800<<10)
	var fields []Field
	vals := map[string][]byte{}
	for _, name := range []string{"f1", "f2", "f3"} {
		fields = append(fields, Field{Name: name, Kind: KindFile, Level: LevelLocked, FileName: name + ".bin"})
		vals[name] = big
	}
	if err := v.CheckPut(Item{Name: "files", Type: TypeCustom, Fields: fields}, vals, nil, lockPw, testLockKDF); err == nil || !strings.Contains(err.Error(), "lock blob") {
		t.Fatalf("CheckPut of an oversized new lock: %v", err)
	}
	_, err := v.PreparePut(Item{Name: "files", Type: TypeCustom, Fields: fields}, vals, nil, lockPw, testLockKDF)
	if err == nil || !strings.Contains(err.Error(), "lock blob") {
		t.Fatalf("oversized new lock: %v", err)
	}
	// Lock-set of three secret files.
	for i := range fields {
		fields[i].Level = LevelSecret
	}
	if err := v.Put(Item{Name: "files", Type: TypeCustom, Fields: fields}, vals); err != nil {
		t.Fatal(err)
	}
	it := mustGet(t, v, "files")
	raised := it
	raised.Fields = slices.Clone(it.Fields)
	for i := range raised.Fields {
		raised.Fields[i].Level = LevelLocked
	}
	if err := v.CheckPut(raised, nil, nil, lockPw, testLockKDF); err == nil || !strings.Contains(err.Error(), "lock blob") {
		t.Fatalf("CheckPut raising secret files into an oversized lock: %v", err)
	}
	if _, err := v.PrepareLockSet(it.ID, it.Version, []string{"f1", "f2", "f3"}, lockPw, testLockKDF); err == nil || !strings.Contains(err.Error(), "lock blob") {
		t.Fatalf("oversized lock-set: %v", err)
	}
	if n.Load() != 0 {
		t.Fatalf("%d derivations for refused oversized locks", n.Load())
	}
	// Two locked files fit; a value edit making a third locked one does not.
	c, err := v.PrepareLockSet(it.ID, it.Version, []string{"f1", "f2"}, lockPw, testLockKDF)
	apply(t, v, c, err)
	it = mustGet(t, v, "files")
	grow := it
	grow.Fields = slices.Clone(it.Fields)
	grow.Fields[2].Level = LevelLocked
	if _, err := v.PreparePut(grow, nil, lockPw, nil, testLockKDF); err == nil || !strings.Contains(err.Error(), "lock blob") {
		t.Fatalf("oversized value edit: %v", err)
	}
	if mustGet(t, v, "files").Version != it.Version {
		t.Fatal("a refused change was applied")
	}
}

func TestTouchesLock(t *testing.T) {
	cur := Item{Type: TypeCard, Lock: &LockInfo{Version: 1}, Fields: []Field{
		{Name: "a", Kind: KindText, Level: LevelPlain},
		{Name: "s", Kind: KindPassword, Level: LevelSecret},
		{Name: "p", Kind: KindPassword, Level: LevelLocked},
		{Name: "q", Kind: KindFile, Level: LevelLocked, FileName: "q.bin"},
	}}
	edit := func(f func(it *Item)) Item {
		it := cur
		it.Lock = nil
		it.Fields = slices.Clone(cur.Fields)
		f(&it)
		return it
	}
	same := edit(func(*Item) {})
	if TouchesLock(cur, same, nil) || TouchesLock(cur, same, map[string][]byte{"a": nil, "s": nil}) {
		t.Fatal("an unrelated edit touches the lock")
	}
	if TouchesLock(cur, edit(func(it *Item) { it.Fields[3].FileName = "" }), nil) {
		t.Fatal("a kept file name touches the lock")
	}
	touch := map[string]Item{
		"rename":     edit(func(it *Item) { it.Fields[2].Name, it.Fields[2].From = "p2", "p" }),
		"reorder":    edit(func(it *Item) { it.Fields[2], it.Fields[3] = it.Fields[3], it.Fields[2] }),
		"remove":     edit(func(it *Item) { it.Fields = it.Fields[:3] }),
		"kind":       edit(func(it *Item) { it.Fields[2].Kind = KindText }),
		"add":        edit(func(it *Item) { it.Fields = append(it.Fields, Field{Name: "n", Kind: KindText, Level: LevelLocked}) }),
		"raise":      edit(func(it *Item) { it.Fields[1].Level = LevelLocked }),
		"lower":      edit(func(it *Item) { it.Fields[2].Level = LevelSecret }),
		"type":       edit(func(it *Item) { it.Type = TypeCustom }),
		"file name":  edit(func(it *Item) { it.Fields[3].FileName = "r.bin" }),
		"swap from":  edit(func(it *Item) { it.Fields[2].From = "q" }),
		"copy value": edit(func(it *Item) { it.Fields[0].From = "p" }),
	}
	for name, fin := range touch {
		if !TouchesLock(cur, fin, nil) {
			t.Errorf("%s does not touch the lock", name)
		}
	}
	if !TouchesLock(cur, same, map[string][]byte{"p": []byte("x")}) {
		t.Error("a new locked value does not touch the lock")
	}
	// A type change of an item without a lock does not touch it.
	nolock := Item{Type: TypeCard, Fields: cur.Fields[:2]}
	if TouchesLock(nolock, Item{Type: TypeCustom, Fields: cur.Fields[:2]}, nil) {
		t.Error("type change of an unlocked item touches a lock")
	}
	if !TouchesLock(Item{}, Item{Type: TypeCard, Fields: cur.Fields}, nil) {
		t.Error("a new item with locked fields does not touch the lock")
	}
}

func lockPlainSeed(n int, entries ...[]byte) []byte {
	b := []byte{lockPlainVersion}
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	for _, e := range entries {
		b = append(b, e...)
	}
	return b
}

func lp16(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

func lockEntrySeed(name, kind, fileName string, value []byte) []byte {
	b := append(lp16(name), lp16(kind)...)
	b = append(b, lp16(fileName)...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(value)))
	return append(b, value...)
}

func TestLockPlainRoundTrip(t *testing.T) {
	in := []lockEntry{
		{name: "pin", kind: KindPIN, value: []byte("1234")},
		{name: "scan", kind: KindFile, fileName: "a.pdf", value: []byte("pdf")},
	}
	b := encodeLockPlain(in)
	if len(b) != lockPlainSize(in) {
		t.Fatalf("size %d, predicted %d", len(b), lockPlainSize(in))
	}
	out, err := decodeLockPlain(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[1].name != "scan" || out[1].fileName != "a.pdf" || string(out[0].value) != "1234" {
		t.Fatalf("decoded %+v", out)
	}
	good := lockPlainSeed(1, lockEntrySeed("pin", "pin", "", []byte("1")))
	bad := [][]byte{
		nil,
		{lockPlainVersion},
		good[:len(good)-1],
		append(bytes.Clone(good), 0),
		append([]byte{2}, good[1:]...),
		lockPlainSeed(0),
		lockPlainSeed(MaxFields + 1),
		lockPlainSeed(1, lockEntrySeed("pin", "pin", "", nil)),
		lockPlainSeed(1, lockEntrySeed("pin", "nope", "", []byte("1"))),
		lockPlainSeed(1, lockEntrySeed("", "pin", "", []byte("1"))),
		lockPlainSeed(1, lockEntrySeed("f", "file", "", []byte("1"))),
		lockPlainSeed(1, lockEntrySeed("f", "text", "a.txt", []byte("1"))),
		lockPlainSeed(1, lockEntrySeed("t", "text", "", bytes.Repeat([]byte("a"), MaxFieldValue+1))),
		lockPlainSeed(2, lockEntrySeed("t", "text", "", []byte("1")), lockEntrySeed("t", "text", "", []byte("1"))),
	}
	for i, b := range bad {
		if _, err := decodeLockPlain(b); !errors.Is(err, ErrFormat) {
			t.Errorf("bad %d accepted: %v", i, err)
		}
	}
}

func FuzzDecodeLockPlain(f *testing.F) {
	good := lockPlainSeed(1, lockEntrySeed("pin", "pin", "", []byte("1234")))
	f.Add([]byte{})
	f.Add(good)
	f.Add(good[:len(good)-2])
	f.Add(lockPlainSeed(MaxFields + 1))
	over := lockPlainSeed(1, lp16("pin"), lp16("pin"), lp16(""))
	over = binary.BigEndian.AppendUint32(over, 0xFFFFFFFF)
	f.Add(over)
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := decodeLockPlain(b)
		if err != nil {
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("error not ErrFormat: %v", err)
			}
			return
		}
		if got := encodeLockPlain(out); !bytes.Equal(got, b) {
			t.Fatal("decode/encode does not round-trip")
		}
	})
}

// The vault file total is judged from lengths before the prompt (CheckPut)
// and before any derivation (PreparePut).
func TestCheckPutFileTotal(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	file := bytes.Repeat([]byte("f"), MaxFileValue)
	for i := range MaxVaultFiles / MaxFileValue {
		it := Item{Name: fmt.Sprintf("file-%d", i), Type: TypeFile, Fields: []Field{{Name: "file", Kind: KindFile, Level: LevelSecret, FileName: "a.bin"}}}
		if err := v.Put(it, map[string][]byte{"file": file}); err != nil {
			t.Fatal(err)
		}
	}
	n := countDerives(t)
	for _, level := range []Level{LevelPlain, LevelSecret, LevelLocked} {
		it := Item{Name: "one-more", Type: TypeFile, Fields: []Field{{Name: "file", Kind: KindFile, Level: level, FileName: "b.bin"}}}
		vals := map[string][]byte{"file": []byte("x")}
		var newLock []byte
		if level == LevelLocked {
			newLock = lockPw
		}
		if err := v.CheckPut(it, vals, nil, newLock, testLockKDF); err == nil || !strings.Contains(err.Error(), "file fields would hold") {
			t.Fatalf("CheckPut over the file total (%s): %v", level, err)
		}
		if _, err := v.PreparePut(it, vals, nil, newLock, testLockKDF); err == nil || !strings.Contains(err.Error(), "file fields would hold") {
			t.Fatalf("PreparePut over the file total (%s): %v", level, err)
		}
	}
	if n.Load() != 0 {
		t.Fatalf("%d derivations for changes over the file total", n.Load())
	}
	// Replacing a file of the same size stays within the total.
	it := mustGet(t, v, "file-0")
	if err := v.CheckPut(it, map[string][]byte{"file": file}, nil, nil, testLockKDF); err != nil {
		t.Fatalf("CheckPut replacing a file: %v", err)
	}
}

// A device transfer (transfer slot, OpenWithTransferKey, SaveNew on the
// new machine) carries the lock blob byte for byte; it still opens with
// the item lock password there.
func TestLockBlobSurvivesTransfer(t *testing.T) {
	src := newEnv(t, soft.NewFakeHardware())
	v, _ := src.create(t)
	it := putLockedCard(t, v, "card")
	before := lockRec(t, v, it.ID)
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	dst := newEnv(t, soft.NewFakeHardware())
	w, err := OpenWithTransferKey(src.path, tk.KEM(), dst.ctr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.EnrollDevice(pass, dst.be); err != nil {
		t.Fatal(err)
	}
	w.RemoveTransferSlots()
	if err := w.SaveNew(dst.path); err != nil {
		t.Fatalf("SaveNew: %v", err)
	}
	x := dst.open(t, pass)
	xit := mustGet(t, x, "card")
	after := lockRec(t, x, xit.ID)
	if !bytes.Equal(before.Blob, after.Blob) || !bytes.Equal(before.Salt, after.Salt) ||
		before.Version != after.Version || before.KDF != after.KDF {
		t.Fatal("the transferred lock differs")
	}
	if got := revealLocked(t, x, xit, "pin", lockPw); got != pinMark {
		t.Fatalf("pin after transfer = %q", got)
	}
	if _, err := x.RevealLocked(xit.ID, xit.Version, "pin", lockPw2); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password after transfer: %v", err)
	}
}
