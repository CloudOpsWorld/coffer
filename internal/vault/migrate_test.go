package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/crypto/sym"
	"coffer/internal/hw/soft"
	"coffer/internal/secmem"
)

const (
	fixturePass    = "v1 fixture passphrase"
	fixtureSSHPriv = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAv2KTOpbwZAC2c6+0y5xvGiRDmueAntLDAdSUoS3hvKQAAAJhKBvS/Sgb0
vwAAAAtzc2gtZWQyNTUxOQAAACAv2KTOpbwZAC2c6+0y5xvGiRDmueAntLDAdSUoS3hvKQ
AAAEDFH54ntWNo/nvyKr2afcZpSb30tW1Ze2dhYXdMo1ilvC/YpM6lvBkALZzr7TLnG8aJ
EOa54Ce0sMB1JShLeG8pAAAAE2ZpeHR1cmVAY29mZmVyLnRlc3QBAg==
-----END OPENSSH PRIVATE KEY-----
`
	fixtureSSHPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC/YpM6lvBkALZzr7TLnG8aJEOa54Ce0sMB1JShLeG8p fixture@coffer.test"
)

// copyFixture copies testdata/v1 into a temp dir and returns the dir.
func copyFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"vault.coffer", "counter2.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "v1", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// editBody opens the body of the vault file at path with vdk, lets edit
// change its JSON, and seals it again under the same header bytes, so the
// file still opens (same header, same counter).
func editBody(t *testing.T, path string, vdk []byte, edit func(m map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, hb, sealed, err := parseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := openUnder(vdk, infoBody, sealed, hb)
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(pt))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	nb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := sealUnder(vdk, infoBody, nb, hb)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, mustEncodeFile(t, hb, ns), 0o600); err != nil {
		t.Fatal(err)
	}
}

// toJSONAny round-trips v through JSON into a generic value for editBody.
func toJSONAny(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var r any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// sealV1 seals a v1 item secret as the v1 code did.
func sealV1(t *testing.T, vdk, vaultID []byte, it *itemV1, secret []byte) {
	t.Helper()
	k := sym.Derive(vdk, infoItem, []byte(it.ID))
	defer secmem.Wipe(k)
	ct, err := sym.Seal(k, secret, itemAAD(vaultID, it.ID, it.Version, it.Type))
	if err != nil {
		t.Fatal(err)
	}
	it.Secret = ct
}

// writeV1Body replaces the body of e's saved vault v with a v1 body holding
// items (each sealed with its secret) and closes v.
func writeV1Body(t *testing.T, e *env, v *Vault, items []itemV1, secrets [][]byte) {
	t.Helper()
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	vdk, id := bytes.Clone(v.vdk), bytes.Clone(v.hdr.VaultID)
	v.Close()
	var recs []any
	for i := range items {
		sealV1(t, vdk, id, &items[i], secrets[i])
		recs = append(recs, toJSONAny(t, items[i]))
	}
	editBody(t, e.path, vdk, func(m map[string]any) {
		delete(m, "body_version")
		m["items"] = recs
	})
}

type fieldSummary struct {
	Name  string
	Kind  FieldKind
	Level Level
	Value string
}

func summarize(it Item) []fieldSummary {
	var out []fieldSummary
	for _, f := range it.Fields {
		out = append(out, fieldSummary{f.Name, f.Kind, f.Level, string(f.Value)})
	}
	return out
}

func reveal(t *testing.T, v *Vault, id, field string) string {
	t.Helper()
	s, err := v.RevealField(id, field)
	if err != nil {
		t.Fatalf("RevealField %s/%s: %v", id, field, err)
	}
	defer secmem.Wipe(s)
	return string(s)
}

func TestMigrateV1Fixture(t *testing.T) {
	dir := copyFixture(t)
	path := filepath.Join(dir, "vault.coffer")
	ctr := soft.NewCounter(dir)
	v, err := Open(path, []byte(fixturePass), soft.NewNone(), ctr)
	if err != nil {
		t.Fatalf("Open fixture: %v", err)
	}
	defer v.Close()
	if !v.ItemsMigrated() {
		t.Fatal("ItemsMigrated() = false for a v1 body")
	}
	check := func(v *Vault) {
		t.Helper()
		web := mustGet(t, v, "web")
		want := []fieldSummary{
			{"username", KindText, LevelPlain, "alice"},
			{"password", KindPassword, LevelSecret, ""},
			{"url", KindURL, LevelPlain, "https://git.example.test/org"},
			{"API key_", KindText, LevelPlain, "x"},
		}
		if web.Type != TypeLogin || !slices.Equal(summarize(web), want) {
			t.Fatalf("web = %s %+v, want login %+v", web.Type, summarize(web), want)
		}
		if got := reveal(t, v, web.ID, "password"); got != "fixture password" {
			t.Fatalf("web password = %q", got)
		}
		deploy := mustGet(t, v, "deploy")
		want = []fieldSummary{
			{"private-key", KindSSHPrivateKey, LevelSecret, ""},
			{"public-key", KindSSHPublicKey, LevelPlain, fixtureSSHPub},
		}
		if deploy.Type != TypeSSHKey || !slices.Equal(summarize(deploy), want) {
			t.Fatalf("deploy = %s %+v, want ssh-key %+v", deploy.Type, summarize(deploy), want)
		}
		if deploy.Plain(FieldPublicKey) != fixtureSSHPub || deploy.Policy != (Policy{Mode: PolicyGrace, GraceMinutes: 5}) {
			t.Fatalf("deploy public key / policy: %q %+v", deploy.Plain(FieldPublicKey), deploy.Policy)
		}
		if got := reveal(t, v, deploy.ID, FieldPrivateKey); got != fixtureSSHPriv {
			t.Fatalf("deploy private key = %q", got)
		}
		tok := mustGet(t, v, "tok")
		want = []fieldSummary{
			{"token", KindPassword, LevelSecret, ""},
			{"url", KindText, LevelPlain, "https://ci.example.test"},
			{"username", KindText, LevelPlain, "bot"},
		}
		if tok.Type != TypeAPIToken || !slices.Equal(summarize(tok), want) {
			t.Fatalf("tok = %s %+v, want api-token %+v", tok.Type, summarize(tok), want)
		}
		if got := reveal(t, v, tok.ID, FieldToken); got != "fixture token" {
			t.Fatalf("tok token = %q", got)
		}
		memo := mustGet(t, v, "memo")
		want = []fieldSummary{{"body", KindMultiline, LevelSecret, ""}}
		if memo.Type != TypeSecureNote || !slices.Equal(summarize(memo), want) {
			t.Fatalf("memo = %s %+v, want secure-note %+v", memo.Type, summarize(memo), want)
		}
		if got := reveal(t, v, memo.ID, FieldBody); got != "fixture memo\nsecond line" {
			t.Fatalf("memo body = %q", got)
		}
	}
	check(v)
	c0, err := ctr.Read()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if c1, _ := ctr.Read(); c1 != c0+1 {
		t.Fatalf("counter %d -> %d after the migrating save, want +1", c0, c1)
	}
	if !v.ItemsMigrated() {
		t.Fatal("ItemsMigrated() reset by Save (it is a session flag)")
	}
	v.Close()
	w, err := Open(path, []byte(fixturePass), soft.NewNone(), ctr)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w.Close()
	if w.ItemsMigrated() {
		t.Fatal("ItemsMigrated() = true after the v2 save")
	}
	check(w)
	if c2, _ := ctr.Read(); c2 != c0+1 {
		t.Fatalf("counter moved on reopen: %d", c2)
	}
}

func TestMigrateSanitizesFieldNames(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	long := strings.Repeat("k", 80)
	longZ := strings.Repeat("k", 79) + "z"
	it := itemV1{ID: "00112233445566778899aabbccddeeff", Name: "key", Type: typeV1SSHKey,
		Fields: map[string]string{
			"private-key": "clashes with the template's Main field",
			"public":      fixtureSSHPub,
			"comment":     "a comment",
			long:          "long one",
			longZ:         "long two",
			"_lead":       "leading underscore",
			"trail ":      "trailing space",
			"":            "empty key",
			"a/b:c":       "bad bytes",
			"multi":       "line 1\nline 2",
			"empty":       "",
		},
		Policy: Policy{Mode: PolicyConfirm}, Version: 3, Created: now().UTC(), Updated: now().UTC()}
	writeV1Body(t, e, v, []itemV1{it}, [][]byte{[]byte(fixtureSSHPriv)})
	want := []fieldSummary{
		{"private-key", KindSSHPrivateKey, LevelSecret, ""},
		{"public-key", KindSSHPublicKey, LevelPlain, fixtureSSHPub},
		{"comment", KindText, LevelPlain, "a comment"},
		{"f", KindText, LevelPlain, "empty key"},
		{"f_lead", KindText, LevelPlain, "leading underscore"},
		{"a_b_c", KindText, LevelPlain, "bad bytes"},
		{strings.Repeat("k", 64), KindText, LevelPlain, "long one"},
		{strings.Repeat("k", 62) + "-2", KindText, LevelPlain, "long two"},
		{"multi", KindMultiline, LevelPlain, "line 1\nline 2"},
		{"private-key-2", KindText, LevelPlain, "clashes with the template's Main field"},
		{"trail_", KindText, LevelPlain, "trailing space"},
	}
	// Map order is random: several opens must migrate identically (P10).
	for i := 0; i < 5; i++ {
		w, err := Open(e.path, pass, e.be, e.ctr)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		got := mustGet(t, w, "key")
		if !slices.Equal(summarize(got), want) {
			w.Close()
			t.Fatalf("open %d: fields\n %+v\nwant\n %+v", i, summarize(got), want)
		}
		for _, f := range got.Fields {
			if err := ValidFieldName(f.Name); err != nil {
				t.Fatalf("migrated name %q: %v", f.Name, err)
			}
		}
		if s := reveal(t, w, got.ID, FieldPrivateKey); s != fixtureSSHPriv {
			t.Fatal("private key not migrated")
		}
		w.Close()
	}
}

func TestSanitizeFieldName(t *testing.T) {
	for _, k := range []string{"", " ", "_", "-x", strings.Repeat(" ", 70), strings.Repeat("a", 63) + " b",
		"é", "\x00", "ok", strings.Repeat("a", 63) + "  "} {
		used, seen := map[string]bool{}, map[string]bool{}
		for i := 0; i < 12; i++ {
			n := migratedName(k, used)
			if err := ValidFieldName(n); err != nil {
				t.Fatalf("migratedName(%q) #%d = %q: %v", k, i, n, err)
			}
			if seen[n] || !used[n] {
				t.Fatalf("migratedName(%q) #%d = %q reused or not recorded", k, i, n)
			}
			seen[n] = true
		}
	}
}

func TestMigrateKeepsIdentity(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	t1 := time.Date(2025, 3, 4, 5, 6, 7, 8, time.UTC)
	t2 := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	items := []itemV1{
		{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "k", Type: typeV1SSHKey, Tags: []string{"x", "y"},
			Policy: Policy{Mode: PolicyGrace, GraceMinutes: 9}, Version: 7, Created: t1, Updated: t2},
		{ID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "p", Type: typeV1Password,
			Fields: map[string]string{"username": "u"}, Policy: Policy{Mode: PolicyConfirm}, Version: 2, Created: t1, Updated: t1},
		{ID: "cccccccccccccccccccccccccccccccc", Name: "empty", Type: typeV1Note,
			Policy: Policy{Mode: PolicyConfirm}, Version: 1, Created: t2, Updated: t2},
	}
	writeV1Body(t, e, v, items, [][]byte{[]byte(fixtureSSHPriv), []byte("pw"), {}})
	w := e.open(t, pass)
	for _, old := range items {
		got := mustGet(t, w, old.ID)
		if got.ID != old.ID || got.Name != old.Name || !slices.Equal(got.Tags, old.Tags) ||
			!got.Created.Equal(old.Created) || !got.Updated.Equal(old.Updated) ||
			got.Version != old.Version || got.Policy != old.Policy {
			t.Fatalf("identity changed:\n before %+v\n after  %+v", old, got)
		}
	}
	if got := mustGet(t, w, "empty"); len(got.Fields) != 0 {
		t.Fatalf("empty v1 secret not dropped: %+v", got.Fields)
	}
	if s := reveal(t, w, items[1].ID, FieldPassword); s != "pw" {
		t.Fatalf("password = %q", s)
	}
}

func TestBodyVersionUnknownRefused(t *testing.T) {
	for _, ver := range []any{5, 1, -1, "2"} { // 4 is BodyVersionAppUnlock
		e := newEnv(t, soft.NewNone())
		v, _ := e.create(t)
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
		vdk := bytes.Clone(v.vdk)
		v.Close()
		editBody(t, e.path, vdk, func(m map[string]any) { m["body_version"] = ver })
		if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrFormat) {
			t.Fatalf("body_version %v: err = %v, want ErrFormat", ver, err)
		}
	}
}

// A v1 body may not carry v2 type names, and a v2 body may not carry v1 ones.
func TestBodyTypeNamesPerVersion(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	writeV1Body(t, e, v, []itemV1{{ID: "dddddddddddddddddddddddddddddddd", Name: "n", Type: TypeLogin,
		Policy: Policy{Mode: PolicyConfirm}, Version: 1}}, [][]byte{[]byte("x")})
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrFormat) {
		t.Fatalf("v1 body with type login: err = %v, want ErrFormat", err)
	}
	b := body{Version: BodyVersion, Items: []itemJSON{{ID: "x", Name: "n", Type: typeV1Password, Version: 1,
		Policy: Policy{Mode: PolicyConfirm}}}, LogKeySealed: []byte{1}, LogKeyCheck: make([]byte, 32), BackupSignPrivSealed: []byte{1}}
	if err := b.validate(); !errors.Is(err, ErrFormat) {
		t.Fatalf("v2 body with type password: err = %v, want ErrFormat", err)
	}
}

// A v1 backup checks and restores; the restored file is v2, so the
// restored vault has nothing unsaved and backs up at once.
func TestRestoreMigratesV1Backup(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	vdk, id := bytes.Clone(v.vdk), bytes.Clone(v.hdr.VaultID)
	v.Close()
	it := itemV1{ID: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Name: "gh", Type: typeV1Token,
		Fields: map[string]string{"url": "https://git.example.test"}, Policy: Policy{Mode: PolicyConfirm}, Version: 1}
	sealV1(t, vdk, id, &it, []byte("tok"))
	bak := filepath.Join(t.TempDir(), "bak.coffer")
	if err := os.WriteFile(bak, snap.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	editBody(t, bak, vdk, func(m map[string]any) {
		delete(m, "body_version")
		m["items"] = []any{toJSONAny(t, it)}
	})
	data, _ := os.ReadFile(bak)
	if cb, err := CheckBackup(data, rk); err != nil || cb.ItemCount != 1 {
		t.Fatalf("CheckBackup of a v1 backup: %+v %v", cb, err)
	}
	d := newEnv(t, soft.NewNone())
	r, err := Restore(data, rk, d.path, pass, d.be, d.ctr)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	defer r.Close()
	if !r.ItemsMigrated() {
		t.Fatal("ItemsMigrated() = false after restoring a v1 backup")
	}
	if _, err := r.Snapshot(); err != nil {
		t.Fatalf("Snapshot right after the restore: %v", err)
	}
	c, _ := d.ctr.Read()
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	if c2, _ := d.ctr.Read(); c2 != c {
		t.Fatalf("a no-op save after the restore moved the counter %d -> %d", c, c2)
	}
	r.Close()
	w := d.open(t, pass)
	if w.ItemsMigrated() {
		t.Fatal("restored file is still v1")
	}
	if got := mustGet(t, w, "gh"); got.Type != TypeAPIToken || got.Plain("url") != "https://git.example.test" ||
		reveal(t, w, got.ID, FieldToken) != "tok" {
		t.Fatalf("restored item: %+v", got)
	}
}

// Ruling c4: the 128-field limit applies on write only. A v1 item with more
// keys migrates, saves and reopens; a write of that item is refused.
func TestMigrateManyFields(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	fields := map[string]string{}
	for i := 0; i < MaxFields+10; i++ {
		fields[fmt.Sprintf("k%03d", i)] = "v"
	}
	it := itemV1{ID: "ffffffffffffffffffffffffffffffff", Name: "big", Type: typeV1Token, Fields: fields,
		Policy: Policy{Mode: PolicyConfirm}, Version: 1, Created: now().UTC(), Updated: now().UTC()}
	writeV1Body(t, e, v, []itemV1{it}, [][]byte{[]byte("tok")})
	w := e.open(t, pass)
	got := mustGet(t, w, "big")
	if len(got.Fields) != MaxFields+11 || got.Plain("k137") != "v" || reveal(t, w, got.ID, FieldToken) != "tok" {
		t.Fatalf("migrated fields: %d", len(got.Fields))
	}
	if err := w.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	w.Close()
	x := e.open(t, pass)
	if got := mustGet(t, x, "big"); len(got.Fields) != MaxFields+11 || x.ItemsMigrated() {
		t.Fatalf("after reopen: %d fields, migrated %v", len(got.Fields), x.ItemsMigrated())
	}
	if err := x.Put(got, nil); err == nil {
		t.Fatal("write of an item over the field limit accepted")
	}
	if s := reveal(t, x, got.ID, FieldToken); s != "tok" {
		t.Fatal("refused write changed the item")
	}
}

// bodyVersionOf reads the body_version of the vault file at path.
func bodyVersionOf(t *testing.T, path string, vdk []byte) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, hb, sealed, err := parseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := openUnder(vdk, infoBody, sealed, hb)
	if err != nil {
		t.Fatal(err)
	}
	var peek struct {
		Version int `json:"body_version"`
	}
	if err := json.Unmarshal(pt, &peek); err != nil {
		t.Fatal(err)
	}
	return peek.Version
}

// TestBodyVersionInternal (N6): a vault holding an internal item is written
// as body version 3 (an older coffer says "unsupported body version", not
// "corrupt"), reads back, and returns to version 2 once the last internal
// item is gone.
func TestBodyVersionInternal(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersion {
		t.Fatalf("plain vault: body_version %d", got)
	}
	it := Item{Name: "coffer.team-grant.x", Type: TypeTeamGrant, Fields: []Field{{Name: "grant-id", Kind: KindText, Level: LevelPlain}}}
	if err := v.Put(it, map[string][]byte{"grant-id": []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersionInternal {
		t.Fatalf("vault with an internal item: body_version %d", got)
	}
	v.Close()
	v, err := Open(e.path, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer v.Close()
	got, err := v.Get("coffer.team-grant.x")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(got.ID); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := bodyVersionOf(t, e.path, v.vdk); got != BodyVersion {
		t.Fatalf("after the internal item went: body_version %d", got)
	}
}

// TestTeamGrantTextFieldsOpen (review I-1): a vault written while the
// team-grant approval and envelopes fields were text keeps opening after
// they became files: each item keeps its own field kinds, the item reads
// back, the vault's other items are untouched, and the item can be
// rewritten with the new kinds.
func TestTeamGrantTextFieldsOpen(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	text := func(n string) Field { return Field{Name: n, Kind: KindText, Level: LevelSecret} }
	old := Item{Name: "coffer.team-grant.old", Type: TypeTeamGrant, Fields: []Field{
		{Name: "grant-id", Kind: KindText, Level: LevelPlain}, text("approval"), text("envelopes"),
		{Name: "version", Kind: KindFile, Level: LevelSecret, FileName: "version.bin"}}}
	if err := v.Put(old, map[string][]byte{"grant-id": []byte("00"), "approval": []byte("b2xk"), "envelopes": []byte("AAAAAA=="), "version": []byte("v")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(Item{Name: "gh", Type: TypeLogin, Fields: loginFields()}, loginValues()); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	v, err := Open(e.path, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer v.Close()
	it, err := v.Get(old.Name)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := it.Field("approval"); !ok || f.Kind != KindText {
		t.Fatalf("the stored item's approval field %+v", f)
	}
	if b, err := v.RevealField(it.ID, "approval"); err != nil || string(b) != "b2xk" {
		t.Fatalf("approval reads %q, %v", b, err)
	}
	if _, err := v.Get("gh"); err != nil {
		t.Fatalf("other item: %v", err)
	}
	// Rewritten with the catalogue's kinds now.
	ti, _ := TypeOf(TypeTeamGrant)
	nw := Item{ID: it.ID, Name: old.Name, Type: TypeTeamGrant}
	vals := map[string][]byte{}
	for _, f := range ti.Fields {
		if f.Name == "a" || f.Name == "sealed-w" {
			continue
		}
		fld := Field{Name: f.Name, Kind: f.Kind, Level: f.Level}
		if f.Kind == KindFile {
			fld.FileName = f.Name + ".bin"
		}
		nw.Fields = append(nw.Fields, fld)
		vals[f.Name] = []byte("x")
	}
	if err := v.Put(nw, vals); err != nil {
		t.Fatalf("rewrite with file fields: %v", err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := v.Get(old.Name)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := got.Field("approval"); !ok || f.Kind != KindFile {
		t.Fatalf("rewritten approval field %+v", f)
	}
}
