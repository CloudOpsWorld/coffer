package vault

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
)

// putLockedLogin adds a login named name whose password is locked under
// lockPw.
func putLockedLogin(t *testing.T, v *Vault, name string) Item {
	t.Helper()
	it := Item{Name: name, Type: TypeLogin, Fields: []Field{
		{Name: "username", Kind: KindText, Level: LevelPlain},
		{Name: FieldPassword, Kind: KindPassword, Level: LevelLocked},
		{Name: "notes", Kind: KindPassword, Level: LevelSecret},
	}}
	vals := map[string][]byte{"username": []byte("alice"), FieldPassword: []byte("hunter2-locked"), "notes": []byte("n0tes")}
	c, err := v.PreparePut(it, vals, nil, lockPw, testLockKDF)
	apply(t, v, c, err)
	return mustGet(t, v, name)
}

// appUnlockRec returns a copy of item id's stored record.
func appUnlockRec(t *testing.T, v *Vault, id string) itemJSON {
	t.Helper()
	v.lock()
	defer v.unlock()
	i := v.findID(id)
	if i < 0 {
		t.Fatalf("no item %s", id)
	}
	return v.items[i]
}

func TestAppUnlockRoundTrip(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedLogin(t, v, "git")
	before := lockRec(t, v, it.ID)
	if err := v.SetAppUnlock(it.ID, it.Version, true); err != nil {
		t.Fatalf("SetAppUnlock: %v", err)
	}
	if err := v.SetAppUnlock(it.ID, it.Version, false); !errors.Is(err, ErrItemChanged) {
		t.Fatalf("stale version: %v", err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	v = e.open(t, pass)
	defer v.Close()
	got := mustGet(t, v, "git")
	if !got.AppUnlock || got.Version != it.Version+1 {
		t.Fatalf("after reopen: app-unlock %v version %d (was %d)", got.AppUnlock, got.Version, it.Version)
	}
	if after := lockRec(t, v, got.ID); string(after.Blob) != string(before.Blob) {
		t.Fatal("SetAppUnlock changed the lock blob")
	}
	if s := revealLocked(t, v, got, FieldPassword, lockPw); s != "hunter2-locked" {
		t.Fatalf("locked password = %q", s)
	}
	if s := reveal(t, v, got.ID, "notes"); s != "n0tes" {
		t.Fatalf("secret field = %q", s)
	}
}

func TestBodyVersionAppUnlock(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedLogin(t, v, "git")
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersion {
		t.Fatalf("no flag: body_version %d", got)
	}
	if err := v.SetAppUnlock(it.ID, it.Version, true); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersionAppUnlock {
		t.Fatalf("with the flag: body_version %d", got)
	}
	rec := appUnlockRec(t, v, it.ID)
	for _, ver := range []int{BodyVersion, BodyVersionInternal} {
		b := body{Version: ver, Items: []itemJSON{rec}, LogKeySealed: []byte{1}, LogKeyCheck: make([]byte, 32), BackupSignPrivSealed: []byte{1}}
		if err := b.validate(); !errors.Is(err, ErrFormat) {
			t.Fatalf("app_unlock in a v%d body: %v", ver, err)
		}
	}
	b := body{Version: BodyVersionAppUnlock, Items: []itemJSON{rec}, LogKeySealed: []byte{1}, LogKeyCheck: make([]byte, 32), BackupSignPrivSealed: []byte{1}}
	if err := b.validate(); err != nil {
		t.Fatalf("v4 body: %v", err)
	}
	rec.Type = TypeCustom // locked, but a type the setting never applies to
	b.Items = []itemJSON{rec}
	if err := b.validate(); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "app_unlock") {
		t.Fatalf("app_unlock on a custom item: %v", err)
	}
	cur := mustGet(t, v, "git")
	if err := v.SetAppUnlock(cur.ID, cur.Version, false); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersion {
		t.Fatalf("flag cleared: body_version %d", got)
	}
}

func TestAppUnlockNeedsLock(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Put(Item{Name: "plain", Type: TypeLogin, Fields: []Field{{Name: FieldPassword, Kind: KindPassword, Level: LevelSecret}}},
		map[string][]byte{FieldPassword: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	p := mustGet(t, v, "plain")
	if err := v.SetAppUnlock(p.ID, p.Version, true); err == nil {
		t.Fatal("app-unlock on an item without a lock")
	}
	card := putLockedCard(t, v, "card")
	if err := v.SetAppUnlock(card.ID, card.Version, true); err == nil {
		t.Fatal("app-unlock on a card")
	}
	// A locked login whose password is only secret: the lock is elsewhere.
	it := Item{Name: "other", Type: TypeLogin, Fields: []Field{
		{Name: FieldPassword, Kind: KindPassword, Level: LevelSecret},
		{Name: "pin", Kind: KindPassword, Level: LevelLocked}}}
	c, err := v.PreparePut(it, map[string][]byte{FieldPassword: []byte("x"), "pin": []byte("y")}, nil, lockPw, testLockKDF)
	apply(t, v, c, err)
	o := mustGet(t, v, "other")
	if err := v.SetAppUnlock(o.ID, o.Version, true); err == nil {
		t.Fatal("app-unlock with the password not locked")
	}
	if _, ok := AppUnlockField(o); ok {
		t.Fatal("AppUnlockField ok for an unlocked password")
	}
	if f, ok := AppUnlockField(mustGet(t, v, "other")); ok || f != FieldPassword {
		t.Fatalf("AppUnlockField = %q %v", f, ok)
	}
}

func TestAppUnlockClearedWithLock(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	on := func(name string) Item {
		it := putLockedLogin(t, v, name)
		if err := v.SetAppUnlock(it.ID, it.Version, true); err != nil {
			t.Fatal(err)
		}
		return mustGet(t, v, name)
	}
	// Lock removed: cleared.
	a := on("a")
	c, err := v.PrepareLockRemove(a.ID, a.Version, lockPw)
	apply(t, v, c, err)
	if mustGet(t, v, "a").AppUnlock {
		t.Fatal("lock-remove kept app-unlock")
	}
	// A put lowering the locked password: cleared.
	b := on("b")
	low := b
	low.Fields = []Field{{Name: "username", Kind: KindText, Level: LevelPlain},
		{Name: FieldPassword, Kind: KindPassword, Level: LevelSecret}, {Name: "notes", Kind: KindPassword, Level: LevelSecret}}
	c, err = v.PreparePut(low, nil, lockPw, nil, testLockKDF)
	apply(t, v, c, err)
	if mustGet(t, v, "b").AppUnlock {
		t.Fatal("lowering the password kept app-unlock")
	}
	// A rename keeping the lock: kept.
	d := on("d")
	d.Name = "d2"
	for i := range d.Fields {
		d.Fields[i].Value = nil
	}
	if err := v.Put(d, nil); err != nil {
		t.Fatal(err)
	}
	if !mustGet(t, v, "d2").AppUnlock {
		t.Fatal("a rename cleared app-unlock")
	}
}

func TestAppUnlockSurvivesRekey(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	it := putLockedLogin(t, v, "git")
	if err := v.SetAppUnlock(it.ID, it.Version, true); err != nil {
		t.Fatal(err)
	}
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	if !mustGet(t, v, "git").AppUnlock {
		t.Fatal("Rekey dropped app-unlock")
	}
}

func TestAppUnlockSurvivesBackup(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t)
	it := putLockedLogin(t, v, "git")
	if err := v.SetAppUnlock(it.ID, it.Version, true); err != nil {
		t.Fatal(err)
	}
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
	if !mustGet(t, r, "git").AppUnlock {
		t.Fatal("restore dropped app-unlock")
	}
}
