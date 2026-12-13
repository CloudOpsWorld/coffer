package agent

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

// unlockedEnv is newEnv with the vault unlocked and a client.
func unlockedEnv(t *testing.T, p hw.Presence) (*env, *Client) {
	t.Helper()
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return e, c
}

func fs(name string, k vault.FieldKind, l vault.Level) FieldSpec {
	return FieldSpec{Name: name, Kind: string(k), Level: string(l)}
}

// entries returns the audit entries of kind with that field.
func entries(evs []audit.Event, kind, field string) []audit.Event {
	var out []audit.Event
	for _, e := range evs {
		if e.Kind == kind && e.Field == field {
			out = append(out, e)
		}
	}
	return out
}

// Review focus 4: a file field at the 1 MiB limit crosses the wire both
// ways; 1 MiB+1, or two 1 MiB files in one put, are refused before any
// prompt; list carries no file data.
func TestFileFieldLineLimit(t *testing.T) {
	p := &countingPresence{}
	_, c := unlockedEnv(t, p)
	big := bytes.Repeat([]byte{0xA5, 0x00, '\n'}, vault.MaxFileValue/3+1)[:vault.MaxFileValue]
	file := FieldSpec{Name: "file", Kind: string(vault.KindFile), Level: string(vault.LevelSecret), FileName: "scan.bin"}
	if _, err := c.Put(PutArgs{Name: "scan", Type: "file", Fields: []FieldSpec{file}},
		map[string][]byte{"file": big}, nil, nil); err != nil {
		t.Fatalf("put 1 MiB file: %v", err)
	}
	got, info, err := c.RevealField("scan", "file", nil)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("reveal 1 MiB file: %d bytes, %v", len(got), err)
	}
	if info.Field.Name != "file" || info.Field.FileName != "scan.bin" || info.Field.Size != vault.MaxFileValue ||
		info.Field.Value != "" || info.Item.Name != "scan" {
		t.Fatalf("FieldInfo: %+v", info)
	}
	n := p.count()
	if _, err := c.Put(PutArgs{Name: "scan2", Type: "file", Fields: []FieldSpec{file}},
		map[string][]byte{"file": append(bytes.Clone(big), 1)}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("1 MiB+1 file: %v", err)
	}
	two := []FieldSpec{file, {Name: "file2", Kind: string(vault.KindFile), Level: string(vault.LevelSecret), FileName: "b"}}
	if _, err := c.Put(PutArgs{Name: "two", Type: "custom", Fields: two},
		map[string][]byte{"file": big, "file2": big}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("two 1 MiB files: %v", err)
	}
	if p.count() != n {
		t.Fatalf("%d prompts for refused puts", p.count()-n)
	}
	resp, err := c.Call(Request{Op: "list"})
	if err != nil || !resp.OK || len(resp.Data) >= 4096 {
		t.Fatalf("list: %d bytes, %v %q", len(resp.Data), err, resp.Err)
	}
}

// The agent bounds the decoded Secret itself (a client that does not check).
func TestRequestSecretBound(t *testing.T) {
	p := &countingPresence{}
	_, c := unlockedEnv(t, p)
	sec := encodeParts([]Part{{Name: partValuePrefix + "file", Value: make([]byte, maxRequestSecret)}})
	resp, err := c.Call(Request{Op: "put", Args: map[string]string{"name": "x", "type": "file", "fields": "file",
		"field.file": "file:secret", "filename.file": "x"}, Secret: sec})
	if err != nil || resp.OK || !errors.Is(remoteErr(resp.Err), ErrBadRequest) {
		t.Fatalf("oversized secret: %+v %v", resp, err)
	}
	if p.count() != 0 {
		t.Fatal("prompted")
	}
}

func TestPlainValue64KiBOverWire(t *testing.T) {
	_, c := unlockedEnv(t, soft.NewPresence(true))
	v := bytes.Repeat([]byte("n"), vault.MaxFieldValue)
	if _, err := c.Put(PutArgs{Name: "big", Type: "custom", Fields: []FieldSpec{fs("note", vault.KindText, vault.LevelPlain)}},
		map[string][]byte{"note": v}, nil, nil); err != nil {
		t.Fatalf("put 64 KiB plain: %v", err)
	}
	m, err := c.Show("big")
	if err != nil || m.Plain("note") != string(v) {
		t.Fatalf("show: %d bytes, %v", len(m.Plain("note")), err)
	}
	if _, err := c.Put(PutArgs{Name: "big2", Type: "custom", Fields: []FieldSpec{fs("note", vault.KindText, vault.LevelPlain)}},
		map[string][]byte{"note": append(v, 'x')}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("64 KiB+1 plain: %v", err)
	}
}

// Ruling P7: a plain field is released without a prompt and without an
// audit entry (it is shown by list and show anyway).
func TestPlainFieldNoPromptNoAudit(t *testing.T) {
	p := &countingPresence{}
	e, c := unlockedEnv(t, p)
	before := len(e.events(t))
	for _, f := range []func(string, string, []byte) ([]byte, FieldInfo, error){c.RevealField, c.CopyField} {
		v, info, err := f("github", "username", nil)
		if err != nil || string(v) != "alice" || info.Field.Level != "plain" {
			t.Fatalf("plain release: %q %+v %v", v, info, err)
		}
	}
	if p.count() != 0 || len(e.events(t)) != before {
		t.Fatalf("plain release: %d prompts, %d new entries", p.count(), len(e.events(t))-before)
	}
}

func TestSecretFieldEveryRevealPrompts(t *testing.T) {
	p := &recPresence{}
	e, c := unlockedEnv(t, p)
	for i := 0; i < 2; i++ {
		v, info, err := c.RevealField("github", "password", nil)
		if err != nil || string(v) != "hunter2" || info.Field.Kind != "password" || info.Field.Value != "" {
			t.Fatalf("reveal %d: %q %+v %v", i, v, info, err)
		}
	}
	ps := p.all()
	if len(ps) != 2 || ps[0].Reason != "reveal field" || !strings.HasPrefix(ps[0].Item, "password of github") {
		t.Fatalf("prompts: %+v", ps)
	}
	evs := entries(e.events(t), audit.KindReveal, "password")
	if len(evs) != 2 {
		t.Fatalf("reveal entries: %+v", evs)
	}
	for _, ev := range evs {
		if ev.Action != audit.ActionReveal || ev.Decision != "allow" || ev.ItemID == "" {
			t.Fatalf("entry: %+v", ev)
		}
	}
}

func TestCopyFieldAction(t *testing.T) {
	p := &recPresence{}
	e, c := unlockedEnv(t, p)
	v, _, err := c.CopyField("github", "password", nil)
	if err != nil || string(v) != "hunter2" {
		t.Fatalf("copy: %q %v", v, err)
	}
	if ps := p.all(); len(ps) != 1 || ps[0].Reason != "copy field" {
		t.Fatalf("prompts: %+v", ps)
	}
	evs := entries(e.events(t), audit.KindReveal, "password")
	if len(evs) != 1 || evs[0].Action != audit.ActionCopy {
		t.Fatalf("entries: %+v", evs)
	}
}

func TestSSHPrivateKeyRevealIsExport(t *testing.T) {
	p := &recPresence{}
	e, c := unlockedEnv(t, p)
	if _, err := c.Put(PutArgs{Name: "deploy", Type: "ssh-key", Fields: []FieldSpec{
		fs("private-key", vault.KindSSHPrivateKey, vault.LevelSecret), fs("passphrase", vault.KindPassword, vault.LevelSecret)}},
		map[string][]byte{"private-key": testKey("k"), "passphrase": []byte("pp")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.RevealField("deploy", "private-key", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.RevealField("deploy", "passphrase", nil); err != nil {
		t.Fatal(err)
	}
	ps := p.all()
	if !strings.HasPrefix(ps[len(ps)-2].Reason, "EXPORT private key") || ps[len(ps)-1].Reason != "reveal field" {
		t.Fatalf("prompts: %+v", ps[len(ps)-2:])
	}
	evs := e.events(t)
	if ev := entries(evs, audit.KindReveal, "private-key"); len(ev) != 1 || ev[0].Action != audit.ActionExport {
		t.Fatalf("private-key entry: %+v", ev)
	}
	if ev := entries(evs, audit.KindReveal, "passphrase"); len(ev) != 1 || ev[0].Action != audit.ActionReveal {
		t.Fatalf("passphrase entry: %+v", ev)
	}
}

func TestPutTypedItemAndLevelChange(t *testing.T) {
	e, c := unlockedEnv(t, soft.NewPresence(true))
	m, err := c.Put(PutArgs{Name: "web", Type: "login", Tags: []string{"w"}, Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelSecret),
		fs("url", vault.KindURL, vault.LevelPlain)}},
		map[string][]byte{"username": []byte("bob"), "password": []byte("pw1"), "url": []byte("https://w.test")}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != "login" || len(m.Fields) != 3 || m.Plain("username") != "bob" || m.Plain("password") != "" {
		t.Fatalf("meta: %+v", m)
	}
	if f, ok := m.Field("password"); !ok || f.Level != "secret" || f.Kind != "password" || f.Value != "" {
		t.Fatalf("password descriptor: %+v", f)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindPut)
	if ev.Action != audit.ActionPut || ev.ItemID != m.ID {
		t.Fatalf("add entry: %+v", ev)
	}
	// Lower the password to plain: the value is kept and becomes visible.
	if _, err := c.Put(PutArgs{ID: m.ID, Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelPlain),
		fs("url", vault.KindURL, vault.LevelPlain)}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	ev, _ = lastOfKind(e.events(t), audit.KindPut)
	if ev.Action != audit.ActionFieldProtectionChange || ev.Field != "password" {
		t.Fatalf("level change entry: %+v", ev)
	}
	sh, _ := c.Show("web")
	if sh.Plain("password") != "pw1" || !sh.Fields[1].BelowTemplate {
		t.Fatalf("after lowering: %+v", sh)
	}
	// A new value only (Fields nil keeps the list).
	if _, err := c.Put(PutArgs{ID: m.ID}, map[string][]byte{"username": []byte("carol")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if sh, _ := c.Show("web"); sh.Plain("username") != "carol" || len(sh.Fields) != 3 {
		t.Fatalf("value update: %+v", sh)
	}
	ev, _ = lastOfKind(e.events(t), audit.KindPut)
	if ev.Action != audit.ActionPut || ev.Field != "" {
		t.Fatalf("value update entry: %+v", ev)
	}
	// A type change, the password kept through From.
	if _, err := c.Put(PutArgs{ID: m.ID, Type: "wifi", Fields: []FieldSpec{
		{Name: "password", Kind: "password", Level: "secret", From: "password"}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	ev, _ = lastOfKind(e.events(t), audit.KindPut)
	if ev.Action != audit.ActionTypeChange {
		t.Fatalf("type change entry: %+v", ev)
	}
	if v, _, err := c.RevealField("web", "password", nil); err != nil || string(v) != "pw1" {
		t.Fatalf("kept value: %q %v", v, err)
	}
	// Bad requests, refused before any prompt.
	for name, tc := range map[string]struct {
		p PutArgs
		v map[string][]byte
	}{
		"unknown kind":       {PutArgs{ID: m.ID, Fields: []FieldSpec{{Name: "a", Kind: "nope", Level: "plain"}}}, map[string][]byte{"a": []byte("x")}},
		"unknown level":      {PutArgs{ID: m.ID, Fields: []FieldSpec{{Name: "a", Kind: "text", Level: "top"}}}, map[string][]byte{"a": []byte("x")}},
		"bad field name":     {PutArgs{ID: m.ID, Fields: []FieldSpec{{Name: "a,b", Kind: "text", Level: "plain"}}}, map[string][]byte{"a,b": []byte("x")}},
		"value for no field": {PutArgs{ID: m.ID}, map[string][]byte{"nosuch": []byte("x")}},
		"invalid value":      {PutArgs{ID: m.ID}, map[string][]byte{"username": []byte("a\nb")}},
		"locked field":       {PutArgs{ID: m.ID, Fields: []FieldSpec{fs("password", vault.KindPassword, vault.LevelLocked)}}, nil},
	} {
		if _, err := c.Put(tc.p, tc.v, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A refused put records the action it attempted (the audit table's
// refusals row), with the field whose level it would have changed.
func TestDeniedPutRecordsAttemptedAction(t *testing.T) {
	p := &switchPresence{}
	e, c := unlockedEnv(t, p)
	p.set(true)
	_, err := c.Put(PutArgs{ID: mustShow(t, c, "github").ID, Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelPlain)}},
		nil, nil, nil)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("denied put: %v", err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindDenied)
	if ev.Action != audit.ActionFieldProtectionChange || ev.Field != "password" || ev.Decision != "denied" {
		t.Fatalf("refusal entry: %+v", ev)
	}
}

func TestTypesOpMatchesCatalogue(t *testing.T) {
	_, c := unlockedEnv(t, soft.NewPresence(true))
	ts, err := c.Types()
	if err != nil {
		t.Fatal(err)
	}
	cat := vault.Catalogue()
	if len(ts) != len(cat) {
		t.Fatalf("%d types, want %d", len(ts), len(cat))
	}
	for i, ti := range cat {
		tm := ts[i]
		if tm.Type != string(ti.Type) || tm.Main != ti.Main || len(tm.Fields) != len(ti.Fields) {
			t.Fatalf("type %d: %+v vs %+v", i, tm, ti)
		}
		for j, f := range ti.Fields {
			if g := tm.Fields[j]; g.Name != f.Name || g.Kind != string(f.Kind) || g.Level != string(f.Level) {
				t.Fatalf("%s field %d: %+v vs %+v", ti.Type, j, g, f)
			}
		}
	}
}

func TestListFilter(t *testing.T) {
	_, c := unlockedEnv(t, soft.NewPresence(true))
	if _, err := c.Put(PutArgs{Name: "aws", Type: "api-token", Tags: []string{"cloud"}, Fields: []FieldSpec{
		fs("token", vault.KindPassword, vault.LevelSecret), fs("issuer", vault.KindText, vault.LevelPlain)}},
		map[string][]byte{"token": []byte("SecretNeedle"), "issuer": []byte("Amazon IAM")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	names := func(f ListFilter) []string {
		t.Helper()
		items, err := c.List(f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range items {
			out = append(out, m.Name)
		}
		return out
	}
	for _, tc := range []struct {
		f    ListFilter
		want string
	}{
		{ListFilter{}, "github,aws"},
		{ListFilter{Type: "api-token"}, "aws"},
		{ListFilter{Type: "token"}, "aws"}, // the v1 alias
		{ListFilter{Type: "login"}, "github"},
		{ListFilter{Tag: "cloud"}, "aws"},
		{ListFilter{Tag: "none"}, ""},
		{ListFilter{Text: "GIT"}, "github"},  // name, case-insensitive
		{ListFilter{Text: "iam"}, "aws"},     // a plain value
		{ListFilter{Text: "ALIC"}, "github"}, // a plain value
		{ListFilter{Text: "clou"}, "aws"},    // a tag
		{ListFilter{Text: "needle"}, ""},     // never a secret value
		{ListFilter{Text: "hunter"}, ""},
		{ListFilter{Type: "login", Text: "iam"}, ""},
	} {
		if got := strings.Join(names(tc.f), ","); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.f, got, tc.want)
		}
	}
}

func TestUseRevealsMainField(t *testing.T) {
	p := &recPresence{}
	e, c := unlockedEnv(t, p)
	it, v, err := e.srv.Use(context.Background(), "github", policy.Requester{PID: 1, Exe: "/bin/x"}, audit.KindReveal)
	if err != nil || string(v) != "hunter2" || it.Name != "github" {
		t.Fatalf("Use: %q %v", v, err)
	}
	if v, err := c.Get("github"); err != nil || string(v) != "hunter2" {
		t.Fatalf("Get: %q %v", v, err)
	}
	if n := len(entries(e.events(t), audit.KindReveal, "password")); n != 2 || len(p.all()) != 2 {
		t.Fatalf("%d entries, %d prompts", n, len(p.all()))
	}
	// A custom item has no Main field.
	if _, err := c.Put(PutArgs{Name: "c", Type: "custom", Fields: []FieldSpec{fs("x", vault.KindText, vault.LevelSecret)}},
		map[string][]byte{"x": []byte("1")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get of a custom item: %v", err)
	}
}

func TestShowNoFileBytes(t *testing.T) {
	p := &countingPresence{}
	_, c := unlockedEnv(t, p)
	big := bytes.Repeat([]byte("f"), vault.MaxFileValue)
	if _, err := c.Put(PutArgs{Name: "doc", Type: "file", Fields: []FieldSpec{
		{Name: "file", Kind: "file", Level: "plain", FileName: "doc.txt"}, fs("description", vault.KindText, vault.LevelPlain)}},
		map[string][]byte{"file": big, "description": []byte("a doc")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	n := p.count()
	resp, err := c.Call(Request{Op: "show", Args: map[string]string{"name": "doc"}})
	if err != nil || !resp.OK || len(resp.Data) >= 8192 {
		t.Fatalf("show: %d bytes, %v", len(resp.Data), err)
	}
	m, _ := c.Show("doc")
	if f, _ := m.Field("file"); f.Value != "" || f.FileName != "doc.txt" || f.Size != len(big) || m.Plain("description") != "a doc" {
		t.Fatalf("show: %+v", m)
	}
	v, _, err := c.RevealField("doc", "file", nil)
	if err != nil || !bytes.Equal(v, big) || p.count() != n {
		t.Fatalf("plain file reveal: %d bytes, %v, %d prompts", len(v), err, p.count()-n)
	}
}

// Ruling P2: a field that does not exist is "not found" with the field
// named, refused before any prompt, through the client.
func TestRevealMissingFieldRoundTrip(t *testing.T) {
	p := &countingPresence{}
	e, c := unlockedEnv(t, p)
	_, _, err := c.RevealField("github", "nosuch", nil)
	if !errors.Is(err, ErrNotFound) || err.Error() != `not found: item has no field "nosuch"` {
		t.Fatalf("missing field: %v", err)
	}
	if ev := entries(e.events(t), audit.KindDenied, "nosuch"); len(ev) != 1 || ev[0].Decision != "no-field" ||
		ev[0].Action != audit.ActionReveal {
		t.Fatalf("refusal entry: %+v", ev)
	}
	if _, _, err := c.RevealField("nosuch", "password", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing item: %v", err)
	}
	if p.count() != 0 {
		t.Fatal("prompted")
	}
}

// Locked fields need the lock password (Task 6): refused, never released.
func TestLockedFieldRefusedForNow(t *testing.T) {
	p := &countingPresence{}
	e, c := unlockedEnv(t, p)
	if err := e.srv.v.Put(vault.Item{Name: "card", Type: vault.TypeCustom, Fields: []vault.Field{
		{Name: "pin", Kind: vault.KindPIN, Level: vault.LevelSecret}}}, map[string][]byte{"pin": []byte("1234")}); err != nil {
		t.Fatal(err)
	}
	it, _ := e.srv.v.Get("card")
	ch, err := e.srv.v.PreparePut(vault.Item{ID: it.ID, Name: "card", Type: vault.TypeCustom, Fields: []vault.Field{
		{Name: "pin", Kind: vault.KindPIN, Level: vault.LevelLocked}}}, nil, nil, []byte("a long lock password"),
		vault.LockKDF{Memory: 8192, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.v.ApplyChange(ch); err != nil {
		t.Fatal(err)
	}
	if v, _, err := c.RevealField("card", "pin", nil); !errors.Is(err, ErrBadRequest) || v != nil {
		t.Fatalf("locked reveal: %q %v", v, err)
	}
	if _, _, err := c.RevealField("card", "pin", []byte("a long lock password")); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("locked reveal with password: %v", err)
	}
	if p.count() != 0 {
		t.Fatal("prompted")
	}
}

// putMain is the tests' shorthand for the pre-v2 put: secret (if not nil)
// is the value of the type's Main field (added as a secret field to a new
// item), and plain (optional) adds or sets plain text fields.
func putMain(c *Client, p PutArgs, secret []byte, plain ...map[string]string) (ItemMeta, error) {
	typ := p.Type
	var cur ItemMeta
	if p.ID != "" {
		var err error
		if cur, err = c.Show(p.ID); err != nil {
			return cur, err
		}
		if typ == "" {
			typ = cur.Type
		}
	}
	t, _ := vault.LegacyType(typ)
	ti, _ := vault.TypeOf(t)
	values := map[string][]byte{}
	var list []FieldSpec
	for _, f := range cur.Fields {
		list = append(list, FieldSpec{Name: f.Name, Kind: f.Kind, Level: f.Level})
	}
	changed := false
	if secret != nil {
		values[ti.Main] = secret
		if _, ok := cur.Field(ti.Main); !ok {
			for _, f := range ti.Fields {
				if f.Name == ti.Main {
					list, changed = append(list, fs(f.Name, f.Kind, vault.LevelSecret)), true
				}
			}
		}
	}
	for _, m := range plain {
		for k, v := range m {
			values[k] = []byte(v)
			if _, ok := cur.Field(k); !ok {
				list, changed = append(list, fs(k, vault.KindText, vault.LevelPlain)), true
			}
		}
	}
	if changed {
		p.Fields = list
	}
	return c.Put(p, values, nil, nil)
}

// Review fix 1: every refusal records the attempted action (audit table,
// refusals row), also before the item is resolved and before the prompt.
func TestRefusalsRecordAttemptedAction(t *testing.T) {
	p := &countingPresence{}
	now := time.Now() // each refusal in a fresh rate-limit window (s.mu held)
	e := newEnv(t, p, 0, func(s *Server) {
		s.refusalClock = func() time.Time { now = now.Add(time.Hour); return now }
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	// No such item: a reveal and a copy.
	c.RevealField("nosuch", "password", nil)
	c.CopyField("nosuch2", "password", nil)
	c.Get("nosuch3")
	want := map[string]string{"nosuch": audit.ActionReveal, "nosuch2": audit.ActionCopy, "nosuch3": audit.ActionReveal}
	for _, ev := range e.events(t) {
		if a, ok := want[ev.Item]; ok && ev.Kind == audit.KindDenied {
			if ev.Action != a {
				t.Fatalf("not-found refusal of %s: %+v", ev.Item, ev)
			}
			delete(want, ev.Item)
		}
	}
	if len(want) != 0 {
		t.Fatalf("no refusal entries for %v", want)
	}
	// A type change refused before the prompt: password -> card-number.
	m, err := putMain(c, PutArgs{Name: "tok", Type: "token"}, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	n := p.count()
	if _, err := c.Put(PutArgs{ID: m.ID, Type: "card", Fields: []FieldSpec{
		{Name: "number", Kind: "card-number", Level: "secret", From: "token"}}}, nil, nil, nil); err == nil || p.count() != n {
		t.Fatalf("type change: %v, %d prompts", err, p.count()-n)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindDenied)
	if ev.Action != audit.ActionTypeChange || ev.Decision != "refused" {
		t.Fatalf("pre-prompt type change refusal: %+v", ev)
	}
	// A lowering refused before the prompt (a value its kind refuses).
	if _, err := c.Put(PutArgs{ID: mustShow(t, c, "github").ID, Fields: []FieldSpec{
		fs("username", vault.KindURL, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelPlain)}},
		nil, nil, nil); err == nil {
		t.Fatal("username kept as url accepted")
	}
	ev, _ = lastOfKind(e.events(t), audit.KindDenied)
	if ev.Action != audit.ActionFieldProtectionChange || ev.Field != "password" {
		t.Fatalf("pre-prompt lowering refusal: %+v", ev)
	}
	// While locked.
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	c.CopyField("github", "password", nil)
	ev, _ = lastOfKind(e.events(t), audit.KindDenied)
	if ev.Decision != "locked" || ev.Action != audit.ActionCopy || ev.Field != "password" {
		t.Fatalf("locked refusal: %+v", ev)
	}
}

// Review item 3: a put keeps the values of fields it gives none (Fields
// nil, or listed without a value) and of From fields.
func TestPutKeepsUnsentValues(t *testing.T) {
	_, c := unlockedEnv(t, soft.NewPresence(true))
	id := mustShow(t, c, "github").ID
	if _, err := c.Put(PutArgs{ID: id}, map[string][]byte{"username": []byte("carol")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if v, _, err := c.RevealField("github", "password", nil); err != nil || string(v) != "hunter2" {
		t.Fatalf("unsent secret after Fields-nil put: %q %v", v, err)
	}
	if _, err := c.Put(PutArgs{ID: id, Fields: []FieldSpec{fs("username", vault.KindText, vault.LevelPlain),
		fs("password", vault.KindPassword, vault.LevelSecret), fs("note", vault.KindText, vault.LevelPlain)}},
		map[string][]byte{"note": []byte("n")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if v, _, err := c.RevealField("github", "password", nil); err != nil || string(v) != "hunter2" {
		t.Fatalf("listed secret without a value: %q %v", v, err)
	}
	if m := mustShow(t, c, "github"); m.Plain("username") != "carol" || m.Plain("note") != "n" {
		t.Fatalf("plain values: %+v", m)
	}
	if _, err := c.Put(PutArgs{ID: id, Fields: []FieldSpec{{Name: "login", Kind: "text", Level: "plain", From: "username"},
		{Name: "pw", Kind: "password", Level: "secret", From: "password"}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if v, _, err := c.RevealField("github", "pw", nil); err != nil || string(v) != "hunter2" {
		t.Fatalf("From secret: %q %v", v, err)
	}
	if m := mustShow(t, c, "github"); m.Plain("login") != "carol" || len(m.Fields) != 2 {
		t.Fatalf("From plain: %+v", m)
	}
}

// Review item 3: serveConn wipes a released value once it is written.
func TestResponseSecretWiped(t *testing.T) {
	var got [][]byte
	var mu sync.Mutex
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		s.afterResponse = func(resp Response) {
			mu.Lock()
			got = append(got, resp.Secret)
			mu.Unlock()
		}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"username", "password"} { // plain (a clone) and secret
		if v, _, err := c.RevealField("github", f, nil); err != nil || len(v) == 0 {
			t.Fatalf("%s: %q %v", f, v, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, s := range got {
		if len(s) == 0 {
			continue
		}
		n++
		if !bytes.Equal(s, make([]byte, len(s))) {
			t.Fatalf("response secret not wiped: %q", s)
		}
	}
	if n != 2 {
		t.Fatalf("%d responses with a secret, want 2", n)
	}
}
