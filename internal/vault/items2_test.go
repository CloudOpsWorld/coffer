package vault

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
)

func loginFields() []Field {
	return []Field{
		{Name: FieldUsername, Kind: KindText, Level: LevelPlain},
		{Name: FieldPassword, Kind: KindPassword, Level: LevelSecret},
	}
}

func loginValues() map[string][]byte {
	return map[string][]byte{FieldUsername: []byte("alice"), FieldPassword: []byte("hunter2")}
}

func TestPutTypedRoundTrip(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if v.ItemsMigrated() {
		t.Fatal("ItemsMigrated() on a new vault")
	}
	if err := v.Put(Item{Name: "gh", Type: TypeLogin, Fields: loginFields()}, loginValues()); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	for _, vv := range []*Vault{v, e.open(t, pass)} {
		items := vv.Items()
		if len(items) != 1 {
			t.Fatalf("items: %d", len(items))
		}
		it := items[0]
		want := []fieldSummary{{"username", KindText, LevelPlain, "alice"}, {"password", KindPassword, LevelSecret, ""}}
		if fmt.Sprint(summarize(it)) != fmt.Sprint(want) || it.Lock != nil {
			t.Fatalf("fields %+v lock %v", summarize(it), it.Lock)
		}
		if f, ok := it.Field(FieldPassword); !ok || f.Value != nil {
			t.Fatalf("password field %+v %v: Value must be nil", f, ok)
		}
		if it.Plain(FieldUsername) != "alice" || it.Plain(FieldPassword) != "" || it.Plain("nope") != "" {
			t.Fatal("Plain")
		}
		if got := reveal(t, vv, it.ID, FieldPassword); got != "hunter2" {
			t.Fatalf("RevealField password = %q", got)
		}
		if got := reveal(t, vv, it.ID, FieldUsername); got != "alice" {
			t.Fatalf("RevealField username = %q", got)
		}
		if _, err := vv.RevealField(it.ID, "nope"); !errors.Is(err, ErrNoField) {
			t.Fatalf("missing field: %v", err)
		}
		if _, err := vv.RevealField("no-such-id", FieldPassword); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing item: %v", err)
		}
	}
}

func TestItemHelpers(t *testing.T) {
	it := Item{Type: TypeLogin, Fields: []Field{
		{Name: FieldPassword, Kind: KindPassword, Level: LevelPlain, Value: []byte("p")},
		{Name: FieldUsername, Kind: KindText, Level: LevelSecret},
		{Name: "doc", Kind: KindFile, Level: LevelPlain, Value: []byte("bytes"), FileName: "a.txt"},
		{Name: "extra", Kind: KindText, Level: LevelPlain, Value: []byte("e")},
	}}
	if !it.BelowTemplate(FieldPassword) || it.BelowTemplate(FieldUsername) || it.BelowTemplate("extra") || it.BelowTemplate("nope") {
		t.Fatal("BelowTemplate")
	}
	if it.Plain("doc") != "" || it.Plain("extra") != "e" || it.Plain(FieldUsername) != "" {
		t.Fatal("Plain")
	}
	if f, ok := it.Field("doc"); !ok || f.FileName != "a.txt" {
		t.Fatal("Field")
	}
	if _, ok := it.Field("nope"); ok {
		t.Fatal("Field found a missing field")
	}
	if k := DefaultLockKDF(); k != (LockKDF{Memory: 262144, Time: 4, Threads: 4}) {
		t.Fatalf("DefaultLockKDF = %+v", k)
	}
}

func TestPutKeepsValuesAndRenames(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	fields := append(loginFields(), Field{Name: "extra", Kind: KindText, Level: LevelPlain})
	vals := loginValues()
	vals["extra"] = []byte("x")
	if err := v.Put(Item{Name: "gh", Type: TypeLogin, Fields: fields}, vals); err != nil {
		t.Fatal(err)
	}
	it := mustGet(t, v, "gh")
	// An update without values keeps every value.
	if err := v.Put(it, nil); err != nil {
		t.Fatal(err)
	}
	it = mustGet(t, v, "gh")
	if it.Version != 2 || reveal(t, v, it.ID, FieldPassword) != "hunter2" || it.Plain("extra") != "x" {
		t.Fatalf("update without values: %+v", it)
	}
	// From renames keep the value; an unlisted field is removed.
	it.Fields = []Field{
		{Name: "user", Kind: KindText, Level: LevelPlain, From: FieldUsername},
		{Name: "pass", Kind: KindPassword, Level: LevelSecret, From: FieldPassword},
	}
	if err := v.Put(it, nil); err != nil {
		t.Fatal(err)
	}
	it = mustGet(t, v, "gh")
	if it.Plain("user") != "alice" || reveal(t, v, it.ID, "pass") != "hunter2" || len(it.Fields) != 2 {
		t.Fatalf("after rename: %+v", summarize(it))
	}
	for _, gone := range []string{FieldUsername, FieldPassword, "extra"} {
		if _, ok := it.Field(gone); ok {
			t.Fatalf("field %s still there", gone)
		}
	}
	// A value for an unlisted field is an error, and changes nothing.
	if err := v.Put(it, map[string][]byte{"extra": []byte("y")}); err == nil {
		t.Fatal("value for an unlisted field accepted")
	}
	// A new field with no value is an error.
	bad := it
	bad.Fields = append(bad.Fields, Field{Name: "novalue", Kind: KindText, Level: LevelPlain})
	if err := v.Put(bad, nil); err == nil || !strings.Contains(err.Error(), `field "novalue" has no value`) {
		t.Fatalf("field without value: %v", err)
	}
	if got := mustGet(t, v, "gh"); got.Version != it.Version {
		t.Fatalf("refused updates changed the item: version %d", got.Version)
	}
	// New values are validated against the field's kind.
	if err := v.Put(it, map[string][]byte{"user": []byte("two\nlines")}); err == nil {
		t.Fatal("multi-line text value accepted")
	}
	// A new value replaces the kept one; values win over From.
	if err := v.Put(it, map[string][]byte{"pass": []byte("new")}); err != nil {
		t.Fatal(err)
	}
	if got := reveal(t, v, it.ID, "pass"); got != "new" {
		t.Fatalf("pass = %q", got)
	}
	// From on a new item is an error.
	if err := v.Put(Item{Name: "n2", Type: TypeCustom, Fields: []Field{{Name: "a", Kind: KindText, Level: LevelPlain, From: "b"}}}, nil); err == nil {
		t.Fatal("From on a new item accepted")
	}
}

func TestLevelChangePlainSecret(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Put(Item{Name: "gh", Type: TypeLogin, Fields: loginFields()}, loginValues()); err != nil {
		t.Fatal(err)
	}
	rec := func() fieldJSON {
		t.Helper()
		for _, f := range v.items[0].Fields {
			if f.Name == FieldUsername {
				return f
			}
		}
		t.Fatal("no username record")
		return fieldJSON{}
	}
	if f := rec(); string(f.Value) != "alice" || f.Sealed != nil {
		t.Fatalf("plain record %+v", f)
	}
	it := mustGet(t, v, "gh")
	it.Fields[0].Level = LevelSecret
	if err := v.Put(it, nil); err != nil {
		t.Fatal(err)
	}
	if f := rec(); f.Value != nil || len(f.Sealed) == 0 {
		t.Fatalf("secret record %+v", f)
	}
	if bytes.Contains(v.items[0].Fields[0].Sealed, []byte("alice")) {
		t.Fatal("sealed value holds the plaintext")
	}
	if got := reveal(t, v, it.ID, FieldUsername); got != "alice" {
		t.Fatalf("username = %q", got)
	}
	it = mustGet(t, v, "gh")
	if it.Plain(FieldUsername) != "" {
		t.Fatal("secret field shown as plain")
	}
	it.Fields[0].Level = LevelPlain
	if err := v.Put(it, nil); err != nil {
		t.Fatal(err)
	}
	if f := rec(); string(f.Value) != "alice" || f.Sealed != nil {
		t.Fatalf("plain again: record %+v", f)
	}
	if got := reveal(t, v, it.ID, FieldPassword); got != "hunter2" {
		t.Fatalf("password = %q", got)
	}
}

func TestFieldSealBoundToName(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	fields := []Field{{Name: "a", Kind: KindText, Level: LevelSecret}, {Name: "b", Kind: KindText, Level: LevelSecret}}
	if err := v.Put(Item{Name: "c", Type: TypeCustom, Fields: fields}, map[string][]byte{"a": []byte("A"), "b": []byte("B")}); err != nil {
		t.Fatal(err)
	}
	id := v.items[0].ID
	if reveal(t, v, id, "a") != "A" || reveal(t, v, id, "b") != "B" {
		t.Fatal("round trip")
	}
	fs := v.items[0].Fields
	fs[0].Sealed, fs[1].Sealed = fs[1].Sealed, fs[0].Sealed
	for _, n := range []string{"a", "b"} {
		if _, err := v.RevealField(id, n); !errors.Is(err, ErrFormat) {
			t.Fatalf("swapped seal of %s: err = %v, want ErrFormat", n, err)
		}
	}
	// Changing the kind recorded next to a seal breaks it too.
	fs[0].Sealed, fs[1].Sealed = fs[1].Sealed, fs[0].Sealed
	fs[0].Kind = KindPassword
	if _, err := v.RevealField(id, "a"); !errors.Is(err, ErrFormat) {
		t.Fatalf("changed kind: err = %v, want ErrFormat", err)
	}
}

func TestPutLimits(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	var many []Field
	vals := map[string][]byte{}
	for i := 0; i <= MaxFields; i++ {
		n := fmt.Sprintf("f%d", i)
		many = append(many, Field{Name: n, Kind: KindText, Level: LevelPlain})
		vals[n] = []byte("v")
	}
	if err := v.Put(Item{Name: "many", Type: TypeCustom, Fields: many}, vals); err == nil {
		t.Fatal("129 fields accepted")
	}
	delete(vals, many[MaxFields].Name)
	if err := v.Put(Item{Name: "many", Type: TypeCustom, Fields: many[:MaxFields]}, vals); err != nil {
		t.Fatalf("128 fields: %v", err)
	}
	long := strings.Repeat("n", MaxFieldName+1)
	if err := v.Put(Item{Name: "long", Type: TypeCustom, Fields: []Field{{Name: long, Kind: KindText, Level: LevelPlain}}},
		map[string][]byte{long: []byte("v")}); err == nil {
		t.Fatal("65-byte field name accepted")
	}
	if err := v.Put(Item{Name: "dup", Type: TypeCustom, Fields: []Field{
		{Name: "a", Kind: KindText, Level: LevelPlain}, {Name: "a", Kind: KindText, Level: LevelSecret}}},
		map[string][]byte{"a": []byte("v")}); err == nil {
		t.Fatal("duplicate field name accepted")
	}
	if err := v.Put(Item{Name: "kind", Type: TypeCustom, Fields: []Field{{Name: "a", Kind: "bogus", Level: LevelPlain}}},
		map[string][]byte{"a": []byte("v")}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	// 16 MiB of files across items is the limit (plain and secret count).
	file := bytes.Repeat([]byte{'z'}, MaxFileValue)
	putFile := func(name string, l Level) error {
		return v.Put(Item{Name: name, Type: TypeFile, Fields: []Field{{Name: "file", Kind: KindFile, Level: l, FileName: "f.bin"}}},
			map[string][]byte{"file": file})
	}
	for i := 0; i < MaxVaultFiles/MaxFileValue; i++ {
		l := LevelSecret
		if i%4 == 0 {
			l = LevelPlain
		}
		if err := putFile(fmt.Sprintf("file-%d", i), l); err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	if err := putFile("one-too-many", LevelSecret); err == nil {
		t.Fatal("17 MiB of files accepted")
	}
	// Replacing a file at the limit is fine: the old value no longer counts.
	it := mustGet(t, v, "file-1")
	if err := v.Put(it, map[string][]byte{"file": file}); err != nil {
		t.Fatalf("replace a file at the limit: %v", err)
	}
}

func TestPutRejectsLockedLevel(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	err := v.Put(Item{Name: "card", Type: TypeCard, Fields: []Field{{Name: "pin", Kind: KindPIN, Level: LevelLocked}}},
		map[string][]byte{"pin": []byte("1234")})
	if err == nil || !strings.Contains(err.Error(), "locked fields need an item lock") {
		t.Fatalf("locked level: %v", err)
	}
	if len(v.Items()) != 0 {
		t.Fatal("refused put stored an item")
	}
}

func TestPutTypeValidity(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	for _, ty := range []ItemType{"password", "note", "token", "bogus", ""} {
		if err := v.Put(Item{Name: "x", Type: ty}, nil); err == nil {
			t.Fatalf("type %q accepted", ty)
		}
	}
	for _, ti := range Catalogue() {
		if err := v.Put(Item{Name: "x-" + string(ti.Type), Type: ti.Type}, nil); err != nil {
			t.Fatalf("type %s: %v", ti.Type, err)
		}
	}
}

func validBody(items ...itemJSON) body {
	return body{Version: BodyVersion, Items: items, LogKeySealed: []byte{1}, LogKeyCheck: make([]byte, 32), BackupSignPrivSealed: []byte{1}}
}

func validLock() *lockJSON {
	return &lockJSON{KDF: DefaultLockKDF(), Salt: make([]byte, 16), Version: 1, Blob: []byte{1}}
}

func TestBodyValidateV2(t *testing.T) {
	base := func() itemJSON {
		return itemJSON{ID: "x", Name: "n", Type: TypeCard, Version: 1, Policy: Policy{Mode: PolicyConfirm},
			Fields: []fieldJSON{
				{Name: "cardholder", Kind: KindText, Level: LevelPlain, Value: []byte("A")},
				{Name: "number", Kind: KindCardNumber, Level: LevelSecret, Sealed: []byte{1, 2}},
				{Name: "pin", Kind: KindPIN, Level: LevelLocked},
			},
			Lock: validLock()}
	}
	if b := validBody(base()); b.validate() != nil {
		t.Fatalf("valid body refused: %v", b.validate())
	}
	cases := map[string]func(it *itemJSON){
		"plain with sealed":     func(it *itemJSON) { it.Fields[0].Sealed = []byte{1} },
		"plain without value":   func(it *itemJSON) { it.Fields[0].Value = nil },
		"secret with value":     func(it *itemJSON) { it.Fields[1].Value = []byte("4111") },
		"secret without sealed": func(it *itemJSON) { it.Fields[1].Sealed = nil },
		"locked with value":     func(it *itemJSON) { it.Fields[2].Value = []byte("1") },
		"locked with sealed":    func(it *itemJSON) { it.Fields[2].Sealed = []byte("1") },
		"locked without lock":   func(it *itemJSON) { it.Lock = nil },
		"lock without locked":   func(it *itemJSON) { it.Fields = it.Fields[:2] },
		"lock memory low":       func(it *itemJSON) { it.Lock.KDF.Memory = 8*1024 - 1 },
		"lock memory high":      func(it *itemJSON) { it.Lock.KDF.Memory = 1024*1024 + 1 },
		"lock time":             func(it *itemJSON) { it.Lock.KDF.Time = 9 },
		"lock threads":          func(it *itemJSON) { it.Lock.KDF.Threads = 0 },
		"lock salt":             func(it *itemJSON) { it.Lock.Salt = make([]byte, 15) },
		"lock version":          func(it *itemJSON) { it.Lock.Version = 0 },
		"lock blob empty":       func(it *itemJSON) { it.Lock.Blob = nil },
		"lock blob too big":     func(it *itemJSON) { it.Lock.Blob = make([]byte, MaxLockBlob+1) },
		"bad field name":        func(it *itemJSON) { it.Fields[0].Name = "_x" },
		"duplicate field":       func(it *itemJSON) { it.Fields[1].Name = "cardholder" },
		"unknown kind":          func(it *itemJSON) { it.Fields[0].Kind = "bogus" },
		"unknown level":         func(it *itemJSON) { it.Fields[0].Level = "bogus" },
		"file name on text":     func(it *itemJSON) { it.Fields[0].FileName = "a" },
		"file without name": func(it *itemJSON) {
			it.Fields[0] = fieldJSON{Name: "scan", Kind: KindFile, Level: LevelPlain, Value: []byte("b")}
		},
	}
	// The field-count limit is a write-time limit (ruling c4): a stored item
	// with more fields (a migrated legacy item) still opens.
	many := base()
	for i := 0; len(many.Fields) <= MaxFields; i++ {
		many.Fields = append(many.Fields, fieldJSON{Name: fmt.Sprintf("f%d", i), Kind: KindText, Level: LevelPlain, Value: []byte("v")})
	}
	if b := validBody(many); b.validate() != nil {
		t.Errorf("body with %d fields refused: %v", len(many.Fields), b.validate())
	}
	for name, mutate := range cases {
		it := base()
		mutate(&it)
		b := validBody(it)
		if err := b.validate(); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err = %v, want ErrFormat", name, err)
		}
	}
}
