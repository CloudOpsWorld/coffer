package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

// historyEvents returns the events of h (gap markers left out).
func historyEvents(h audit.History) []audit.Event {
	var out []audit.Event
	for _, r := range h.Records {
		if r.Event != nil {
			out = append(out, *r.Event)
		}
	}
	return out
}

// A rename keeps one history (keyed by item ID); reading it needs no
// presence and writes no audit entry.
func TestHistoryFiltersByItemID(t *testing.T) {
	p := &countingPresence{}
	e, c := unlockedEnv(t, p)
	m, err := c.Put(PutArgs{Name: "web", Type: "login", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelSecret)}},
		map[string][]byte{"username": []byte("bob"), "password": []byte("pw-SECRETMARK")}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.RevealField("web", "password", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Put(PutArgs{ID: m.ID, Name: "web2"}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.CopyField("web2", "password", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	prompts, mark := p.count(), len(e.events(t))
	h, err := c.ItemHistory("web2", time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.ItemID != m.ID {
		t.Fatalf("item id %q, want %q", h.ItemID, m.ID)
	}
	var got []string
	for _, ev := range historyEvents(h) {
		if ev.ItemID != m.ID {
			t.Fatalf("other item's event: %+v", ev)
		}
		got = append(got, ev.Item+":"+ev.Action+":"+ev.Decision)
	}
	want := []string{"web:put:", "web:reveal:allow", "web2:put:", "web2:copy:allow"}
	if !slices.Equal(got, want) {
		t.Fatalf("history %v\nwant %v", got, want)
	}
	for _, r := range h.Records {
		if r.Source != "audit.log" {
			t.Fatalf("source %q", r.Source)
		}
	}
	// By id as well.
	if h2, err := c.ItemHistory(m.ID, time.Time{}, 0); err != nil || len(h2.Records) != len(h.Records) {
		t.Fatalf("by id: %d records, %v", len(h2.Records), err)
	}
	if p.count() != prompts || len(e.events(t)) != mark {
		t.Fatalf("history prompted (%d) or was audited (%d entries)", p.count()-prompts, len(e.events(t))-mark)
	}
}

// A deleted item's history stays reachable by its id (not by its name).
func TestHistoryDeletedItemByID(t *testing.T) {
	_, c := unlockedEnv(t, &countingPresence{})
	m := mustShow(t, c, "github")
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete("github"); err != nil {
		t.Fatal(err)
	}
	h, err := c.ItemHistory(m.ID, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	evs := historyEvents(h)
	if len(evs) < 2 || evs[len(evs)-1].Action != audit.ActionDelete || evs[0].Action != audit.ActionReveal {
		t.Fatalf("deleted item history: %+v", evs)
	}
	if _, err := c.ItemHistory("github", time.Time{}, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted name = %v, want not found", err)
	}
	if _, err := c.ItemHistory("nosuchitem", time.Time{}, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown name = %v, want not found", err)
	}
	// An id-shaped value that was never used: an empty history.
	if h, err := c.ItemHistory(strings.Repeat("0", 32), time.Time{}, 0); err != nil || len(historyEvents(h)) != 0 {
		t.Fatalf("unused id: %+v, %v", h, err)
	}
}

func TestHistoryTamperedLogReported(t *testing.T) {
	e, c := unlockedEnv(t, &countingPresence{})
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte(`"item":"github"`)) + len(`"item":"g`)
	b[i] ^= 1
	if err := os.WriteFile(e.logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := c.ItemHistory("github", time.Time{}, 0)
	if !errors.Is(err, ErrAuditTampered) || len(h.Records) != 0 || !strings.Contains(err.Error(), "seq") {
		t.Fatalf("ItemHistory on a tampered log: %+v, %v", h, err)
	}
}

// The agent's quarantine flow (as in TestTamperedLogQuarantinedOnUnlock):
// the quarantined file was tampered, so it does not verify against the
// old head; history says so and where the current log starts.
func TestHistoryQuarantinedIncludedAndLabelled(t *testing.T) {
	e, c := unlockedEnv(t, &countingPresence{})
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"item":"github"`), []byte(`"item":"gitlab"`), 1)
	if err := os.WriteFile(e.logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := c.Unlock(pass)
	if err != nil || info.LogQuarantined == "" {
		t.Fatalf("unlock: %+v %v", info, err)
	}
	if _, _, err := c.CopyField("github", "password", nil); err != nil {
		t.Fatal(err)
	}
	h, err := c.ItemHistory("github", time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(info.LogQuarantined)
	if len(h.Records) != 3 {
		t.Fatalf("records: %+v", h.Records)
	}
	r := h.Records
	if r[0].Source != name || r[0].Event != nil || !strings.HasPrefix(r[0].Gap, name+": does not verify (") ||
		!strings.HasSuffix(r[0].Gap, "); its entries are not shown") {
		t.Fatalf("quarantined file record: %+v", r[0])
	}
	if r[1].Source != "audit.log" || r[1].Event != nil || !strings.HasPrefix(r[1].Gap, "log quarantined at ") ||
		!strings.HasSuffix(r[1].Gap, "; earlier history is in "+name) {
		t.Fatalf("gap marker: %+v", r[1])
	}
	if r[2].Source != "audit.log" || r[2].Event == nil || r[2].Event.Action != audit.ActionCopy {
		t.Fatalf("event after the quarantine: %+v", r[2])
	}
}

func TestHistoryBadArgs(t *testing.T) {
	_, c := unlockedEnv(t, &countingPresence{})
	for _, args := range []map[string]string{
		{},
		{"name": "github", "since": "yesterday"},
		{"name": "github", "limit": "0"},
		{"name": "github", "limit": "x"},
	} {
		if _, err := c.do("item-history", args, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("%v: %v, want bad request", args, err)
		}
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ItemHistory("github", time.Time{}, 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
}

func TestHistorySinceLimitOp(t *testing.T) {
	_, c := unlockedEnv(t, &countingPresence{})
	for i := 0; i < 3; i++ {
		if _, err := c.Get("github"); err != nil {
			t.Fatal(err)
		}
	}
	h, err := c.ItemHistory("github", time.Time{}, 2)
	if err != nil || len(historyEvents(h)) != 2 || !h.Truncated {
		t.Fatalf("limit 2: %+v, %v", h, err)
	}
	if h, err := c.ItemHistory("github", time.Now().Add(time.Hour), 0); err != nil || len(historyEvents(h)) != 0 {
		t.Fatalf("since the future: %+v, %v", h, err)
	}
}

// Every action of spec §7 appears in the item's history with Action set,
// and the history carries no field value or lock password.
func TestHistoryCoversActions(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	le.env.srv.totpNow = func() time.Time { return time.Unix(59, 0) }
	c := le.c
	values := map[string][]byte{"username": []byte("alice-PLAINMARK"), "password": []byte("pw-SECRETMARK"), "totp": []byte(totpSeed)}
	m, err := c.Put(PutArgs{Name: "acct", Type: "login", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelSecret),
		fs("totp", vault.KindTOTP, vault.LevelSecret)}}, values, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, _, err = c.RevealField("acct", "password", nil)
	step("reveal", err)
	_, _, err = c.CopyField("acct", "password", nil)
	step("copy", err)
	_, _, err = c.TOTP("acct", "", nil)
	step("totp", err)
	_, err = c.RevealForGit("acct")
	step("git", err)
	step("lock-set", c.ItemLockSet("acct", []string{"password"}, lockPW))
	if _, _, err := c.RevealField("acct", "password", wrongPW); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong lock password: %v", err)
	}
	le.h.advance(time.Hour) // past the backoff
	step("lock-change", c.ItemLockChange("acct", lockPW, lockPW2))
	step("lock-remove", c.ItemLockRemove("acct", lockPW2))
	_, err = c.Put(PutArgs{ID: m.ID, Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelPlain),
		fs("totp", vault.KindTOTP, vault.LevelSecret)}}, nil, nil, nil)
	step("field-protection-change", err)
	_, err = c.Put(PutArgs{ID: m.ID, Type: "wifi", Fields: []FieldSpec{
		{Name: "password", Kind: "password", Level: "secret", From: "password"}}}, nil, nil, nil)
	step("type-change", err)
	step("delete", c.Delete(m.ID))

	key, err := c.Put(PutArgs{Name: "deploy", Type: "ssh-key", Fields: []FieldSpec{
		fs("private-key", vault.KindSSHPrivateKey, vault.LevelSecret)}}, map[string][]byte{"private-key": testKey("k")}, nil, nil)
	step("put key", err)
	step("ssh-sign", le.srv.UseSSHKey(context.Background(), key.ID, "SHA256:x", policy.Requester{PID: 1, Exe: "/bin/ssh"}, localBind,
		func([]byte) (string, error) { return "", nil }))
	_, _, err = c.RevealField("deploy", "private-key", nil)
	step("export", err)

	seen := map[string]bool{}
	for _, id := range []string{m.ID, "deploy"} {
		h, err := c.ItemHistory(id, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range historyEvents(h) {
			if ev.Action == "" {
				t.Fatalf("event without action: %+v", ev)
			}
			seen[ev.Action] = true
		}
		raw, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range [][]byte{values["username"], values["password"], []byte(totpSeed), lockPW, lockPW2, wrongPW, testKey("k")} {
			if bytes.Contains(raw, secret) {
				t.Fatalf("history of %s contains %q", id, secret)
			}
		}
	}
	for _, a := range []string{audit.ActionReveal, audit.ActionCopy, audit.ActionTOTP, audit.ActionSSHSign, audit.ActionGitCredential,
		audit.ActionExport, audit.ActionLockSet, audit.ActionLockChange, audit.ActionLockRemove, audit.ActionLockFailed,
		audit.ActionPut, audit.ActionTypeChange, audit.ActionFieldProtectionChange, audit.ActionDelete} {
		if !seen[a] {
			t.Errorf("action %s missing from history (seen %v)", a, seen)
		}
	}
}

// An oversized answer loses its oldest events, never a gap marker.
func TestFitHistory(t *testing.T) {
	h := audit.History{ItemID: "x", Records: []audit.Record{{Source: "a", Gap: "gap"}}}
	for i := 0; i < 50; i++ {
		h.Records = append(h.Records, audit.Record{Source: "audit.log", Event: &audit.Event{Seq: uint64(i + 1), Item: strings.Repeat("\x01", 100)}})
	}
	b, err := fitHistory(&h, 8<<10)
	if err != nil || len(b) > 8<<10 || !h.Truncated {
		t.Fatalf("fit: %d bytes, truncated %v, %v", len(b), h.Truncated, err)
	}
	if h.Records[0].Gap != "gap" || h.Records[len(h.Records)-1].Event.Seq != 50 || len(h.Records) < 3 {
		t.Fatalf("kept %d records: first %+v", len(h.Records), h.Records[0])
	}
	var back audit.History
	if err := json.Unmarshal(b, &back); err != nil || len(back.Records) != len(h.Records) || !back.Truncated {
		t.Fatalf("encoding: %v", err)
	}
	small := audit.History{Records: []audit.Record{{Gap: "gap"}}}
	if _, err := fitHistory(&small, 4); err == nil {
		t.Fatal("gap markers alone over the bound: no error")
	}
	fits := audit.History{Records: h.Records[:2]}
	if _, err := fitHistory(&fits, 8<<10); err != nil || fits.Truncated {
		t.Fatalf("an answer that fits was changed: %v", err)
	}
}

// An entry after the last keyed one (here appended unkeyed by another
// writer) reaches the client after a gap marker and flagged Unverified.
func TestHistoryUnsealedEntryLabelled(t *testing.T) {
	e, c := unlockedEnv(t, &countingPresence{})
	m := mustShow(t, c, "github")
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	l, err := audit.Open(e.logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A refusal: the only item entry the agent writes unkeyed (FR-1).
	err = l.AppendLocked(audit.Event{Kind: audit.KindDenied, Item: "github", ItemID: m.ID, Action: audit.ActionCopy})
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.ItemHistory("github", time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := h.Records
	if len(r) < 3 {
		t.Fatalf("records: %+v", r)
	}
	gap, last, prev := r[len(r)-2], r[len(r)-1], r[len(r)-3]
	if gap.Event != nil || !strings.HasPrefix(gap.Gap, "1 of this item's entries after seq ") ||
		!strings.HasSuffix(gap.Gap, " is not sealed by the log key and cannot be verified") {
		t.Fatalf("gap marker: %+v", gap)
	}
	if last.Event == nil || !last.Unverified || last.Event.Action != audit.ActionCopy {
		t.Fatalf("unsealed event: %+v", last)
	}
	if prev.Event == nil || prev.Unverified || prev.Event.Action != audit.ActionReveal {
		t.Fatalf("sealed event: %+v", prev)
	}
	raw, _ := json.Marshal(h)
	if bytes.Count(raw, []byte(`"unverified":true`)) != 1 {
		t.Fatalf("wire label: %s", raw)
	}
}

// Unverified events are dropped before any verified one.
func TestFitHistoryUnverifiedFirst(t *testing.T) {
	h := audit.History{ItemID: "x"}
	for i := 0; i < 20; i++ {
		h.Records = append(h.Records, audit.Record{Event: &audit.Event{Seq: uint64(i + 1), Item: strings.Repeat("\x01", 100)}})
	}
	h.Records = append(h.Records, audit.Record{Gap: "tail"})
	for i := 0; i < 40; i++ {
		h.Records = append(h.Records, audit.Record{Unverified: true, Event: &audit.Event{Seq: uint64(i + 21), Item: strings.Repeat("\x01", 100)}})
	}
	full, _ := json.Marshal(audit.History{ItemID: "x", Records: h.Records[:21]})
	if _, err := fitHistory(&h, len(full)+700); err != nil {
		t.Fatal(err)
	}
	var v int
	for _, r := range h.Records {
		if r.Event != nil && !r.Unverified {
			v++
		}
	}
	if v != 20 || !h.Truncated {
		t.Fatalf("verified kept %d of 20 (records %d)", v, len(h.Records))
	}
}

// FR-1 (final review, Critical): a chain-valid unkeyed "reveal allow"
// entry appended by another process while the vault is locked is never
// shown as verified after the next unlock seals the log: verification
// rejects it, so the unlock quarantines the log, and the quarantined file
// does not verify, so none of its entries are shown.
func TestHistoryForgedEntryAtUnlockNotVerified(t *testing.T) {
	e, c := unlockedEnv(t, &countingPresence{})
	m := mustShow(t, c, "github")
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	l, err := audit.Open(e.logPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = l.AppendLocked(audit.Event{Kind: audit.KindReveal, Item: "github", ItemID: m.ID, Requester: "/home/bob/evil",
		Decision: "allow", Field: "password", Action: audit.ActionReveal})
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	if info.LogQuarantined == "" {
		t.Fatal("the log with a forged item entry was sealed, not quarantined")
	}
	h, err := c.ItemHistory("github", time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range h.Records {
		if r.Event != nil && r.Event.Requester == "/home/bob/evil" {
			t.Fatalf("forged entry shown (unverified=%v): %+v", r.Unverified, r)
		}
	}
}
