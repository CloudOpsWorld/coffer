package agent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"testing"

	"coffer/internal/audit"
	"coffer/internal/team/client"
	"coffer/internal/team/proto"
)

// settingsDial records its client's TypeSettings answers and, once
// replaying, serves the recorded one instead of the server's. It also
// records the request types each session sent.
type settingsDial struct {
	mu       sync.Mutex
	last     []byte     // the last answer the server gave
	replay   []byte     // served instead, when set
	sessions [][]uint16 // the request types of each session, in dial order
}

type settingsConn struct {
	client.Conn
	d *settingsDial
	i int // this session's index in d.sessions
}

func (c *settingsConn) WriteFrame(typ uint16, b []byte) error {
	c.d.mu.Lock()
	c.d.sessions[c.i] = append(c.d.sessions[c.i], typ)
	c.d.mu.Unlock()
	return c.Conn.WriteFrame(typ, b)
}

func (c *settingsConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	if err != nil || typ != proto.Resp(proto.TypeSettings) {
		return typ, b, err
	}
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if c.d.replay != nil {
		return typ, c.d.replay, nil
	}
	c.d.last = b
	return typ, b, nil
}

func (d *settingsDial) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	c, err := client.Dial(ctx, addr, sg, node, knock)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessions = append(d.sessions, nil)
	return &settingsConn{Conn: c, d: d, i: len(d.sessions) - 1}, nil
}

// since is the request types of the sessions dialled from session n on.
func (d *settingsDial) since(n int) [][]uint16 {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([][]uint16, 0, len(d.sessions)-n)
	for _, s := range d.sessions[n:] {
		out = append(out, slices.Clone(s))
	}
	return out
}

func (d *settingsDial) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sessions)
}

// tighten has a, then b, run team-alert-rules-set with args: applied.
func (w *teamWorld) tighten(a, b string, args map[string]string) {
	w.t.Helper()
	var ra, rb map[string]any
	w.do(a, "team-alert-rules-set", args, nil, &ra)
	w.sync(b)
	w.do(b, "team-alert-rules-set", args, nil, &rb)
	if ra["applied"] != false || rb["applied"] != true || ra["body"] != rb["body"] {
		w.t.Fatalf("%s then %s: %+v, %+v", a, b, ra, rb)
	}
}

// promote makes name a team admin (alice proposes, bob co-signs).
func (w *teamWorld) promote(name string) {
	w.t.Helper()
	key := w.keyOf(name)
	w.govern("alice", "bob", map[string]string{"change": "team-admin-add", "member": hex.EncodeToString(key[:])})
}

// TestAgentAlertRulesTurnover (T6-1): a second admin whose verified log
// is past the first's copies the first's log size from the verified
// waiting change, so both sign the same bytes; thresholds applied by an
// admin since demoted still verify, and the remaining admins tighten
// them further.
func TestAgentAlertRulesTurnover(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.promote("carol")
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "10"})

	// alice signs at her log size; the log grows before bob signs.
	args := map[string]string{"rule": "late-use", "share": "70"}
	var a, b map[string]any
	w.do("alice", "team-alert-rules-set", args, nil, &a)
	signedAt := w.session("alice").c.State().Seq
	w.govern("bob", "carol", map[string]string{"change": "scope-create", "scope": "eng"})
	if w.session("bob").c.State().Seq <= signedAt {
		t.Fatal("bob's log did not grow")
	}
	w.do("bob", "team-alert-rules-set", args, nil, &b)
	if b["applied"] != true || a["body"] != b["body"] {
		t.Fatalf("alice %+v, bob %+v: bob did not sign alice's bytes", a, b)
	}

	// alice demoted: the thresholds she signed still verify.
	key := w.keyOf("alice")
	w.govern("bob", "carol", map[string]string{"change": "team-admin-remove", "member": hex.EncodeToString(key[:])})
	var info, next AlertRulesInfo // fresh each: omitted fields would keep old values
	w.do("carol", "team-alert-rules", nil, nil, &info)
	if info.Seq != 2 || info.Unverified != "" || !slices.Contains(info.Signers, "alice") || info.Rules[2].Share != 70 {
		t.Fatalf("after alice's demotion: %+v", info)
	}
	w.tighten("carol", "bob", map[string]string{"rule": "request-burst", "n": "9"})
	w.do("bob", "team-alert-rules", nil, nil, &next)
	if next.Seq != 3 || next.Unverified != "" || next.Rules[0].N != 9 || next.Rules[2].Share != 70 {
		t.Fatalf("after the next tightening: %+v", next)
	}
}

// TestAgentAlertRulesRollback (T6-1): the agent keeps the newest
// thresholds it verified (the high-water mark, in the vault); an older
// setting served later, genuine as it is, is shown as a rollback,
// audited, and never built on, also after the vault is locked and
// unlocked again.
func TestAgentAlertRulesRollback(t *testing.T) {
	w := newTeamWorld(t)
	d := &settingsDial{}
	w.dials["alice"] = d.dial
	w.found()
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "10"})
	var info AlertRulesInfo
	w.do("alice", "team-alert-rules", nil, nil, &info)
	d.mu.Lock()
	old := d.last // seq 1, applied
	d.mu.Unlock()
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "9"})
	var two AlertRulesInfo
	w.do("alice", "team-alert-rules", nil, nil, &two)
	if two.Seq != 2 || two.Unverified != "" {
		t.Fatalf("seq 2: %+v", two)
	}
	if seen, err := proto.UnmarshalSetting(w.session("alice").rulesSeen); err != nil || seen.Seq != 2 {
		t.Fatalf("high-water mark %+v %v", seen, err)
	}

	d.mu.Lock()
	d.replay = old
	d.mu.Unlock()
	// N3: the CLI's preview of a change does not audit the rollback; the
	// real run does.
	rollbacks := func() int { return len(eventsOf(w.eventsLocked("alice"), audit.KindTeamSync, "rollback")) }
	before := rollbacks()
	if _, err := w.cl["alice"].Team("team-preview", map[string]string{"op": "team-alert-rules-set", "rule": "request-burst", "n": "8"}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("preview of a change on a rollback: %v", err)
	}
	if rollbacks() != before {
		t.Fatal("the preview audited the rollback")
	}
	for range 2 {
		var info AlertRulesInfo
		w.do("alice", "team-alert-rules", nil, nil, &info)
		if info.Seq != 1 || !strings.HasPrefix(info.Unverified, "rollback: the server holds seq 1; this computer verified seq 2") {
			t.Fatalf("an older setting served: %+v", info)
		}
		n := w.prompts("alice")
		if _, err := w.cl["alice"].Team("team-alert-rules-set", map[string]string{"rule": "request-burst", "n": "8"}, nil, nil); err == nil ||
			!strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("a change built on a rollback: %v", err)
		}
		if w.prompts("alice") != n {
			t.Fatal("prompted for a change built on a rollback")
		}
		if evs := eventsOf(w.eventsLocked("alice"), audit.KindTeamSync, "rollback"); len(evs) == 0 ||
			!strings.Contains(evs[len(evs)-1].Method, "this computer verified seq 2") {
			t.Fatalf("rollback audit %+v", evs)
		}
		w.relock("alice") // the high-water mark is kept in the vault
		w.sync("alice")
	}
}

// TestAgentRulesMarkOnSync (N2): the high-water mark advances on a sync
// whenever the thresholds verify, not only when the member runs a
// thresholds command; a rollback a sync sees is audited once while it
// lasts.
func TestAgentRulesMarkOnSync(t *testing.T) {
	w := newTeamWorld(t)
	d := &settingsDial{}
	w.dials["bob"] = d.dial
	w.found()
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "10"})
	if w.session("bob").rulesSeen != nil {
		t.Fatal("a mark before bob saw the applied thresholds")
	}
	w.sync("bob")
	d.mu.Lock()
	old := d.last
	d.mu.Unlock()
	if seen, err := proto.UnmarshalSetting(w.session("bob").rulesSeen); err != nil || seen.Seq != 1 {
		t.Fatalf("bob's mark after a sync: %+v %v", seen, err)
	}
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "9"})
	w.sync("bob")
	if seen, err := proto.UnmarshalSetting(w.session("bob").rulesSeen); err != nil || seen.Seq != 2 {
		t.Fatalf("bob's mark after the next: %+v %v", seen, err)
	}
	d.mu.Lock()
	d.replay = old
	d.mu.Unlock()
	w.sync("bob")
	w.sync("bob")
	if evs := eventsOf(w.eventsLocked("bob"), audit.KindTeamSync, "rollback"); len(evs) != 1 {
		t.Fatalf("rollback audits by two syncs: %+v", evs)
	}
}

// TestAgentSyncRulesOneSession (T6 M1): a team admin's sync reads the
// thresholds in the sync's own session, never in a session of its own;
// a member who is no team admin does not read them at all.
func TestAgentSyncRulesOneSession(t *testing.T) {
	w := newTeamWorld(t)
	d := &settingsDial{}
	w.dials["bob"] = d.dial
	dc := &settingsDial{}
	w.dials["carol"] = dc.dial
	w.found()
	w.admit("carol", nil)
	w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": "10"})
	w.sync("carol")
	n, nc := d.count(), dc.count()
	w.sync("bob")
	read := 0
	for _, types := range d.since(n) {
		if !slices.Contains(types, proto.TypeSettings) {
			continue
		}
		read++
		if !slices.Contains(types, proto.TypeSync) {
			t.Fatalf("a session of bob's sync read the thresholds on its own: %v", types)
		}
	}
	if read == 0 {
		t.Fatal("bob's sync did not read the thresholds")
	}
	if seen, err := proto.UnmarshalSetting(w.session("bob").rulesSeen); err != nil || seen.Seq != 1 {
		t.Fatalf("bob's mark after a sync: %+v %v", seen, err)
	}
	w.sync("carol")
	for _, types := range dc.since(nc) {
		if slices.Contains(types, proto.TypeSettings) {
			t.Fatalf("carol, no team admin, read the thresholds: %v", types)
		}
	}
}

// TestAgentRulesRollbackKind (T6 M2): a sync audits a rollback once per
// kind: a server that varies its claim within a kind (seq 1, then seq 2,
// below the mark at seq 3) writes one audit; another kind (no setting
// at all) a second; one that ends and comes back, a third.
func TestAgentRulesRollbackKind(t *testing.T) {
	w := newTeamWorld(t)
	d := &settingsDial{}
	w.dials["bob"] = d.dial
	w.found()
	var answers [][]byte
	for _, n := range []string{"10", "9", "8"} {
		w.tighten("alice", "bob", map[string]string{"rule": "request-burst", "n": n})
		w.sync("bob")
		d.mu.Lock()
		answers = append(answers, d.last)
		d.mu.Unlock()
	}
	if seen, err := proto.UnmarshalSetting(w.session("bob").rulesSeen); err != nil || seen.Seq != 3 {
		t.Fatalf("bob's mark: %+v %v", seen, err)
	}
	rollbacks := func() []audit.Event { return eventsOf(w.eventsLocked("bob"), audit.KindTeamSync, "rollback") }
	serve := func(b []byte) {
		d.mu.Lock()
		d.replay = b
		d.mu.Unlock()
		w.sync("bob")
	}
	serve(answers[0])
	serve(answers[1])
	if evs := rollbacks(); len(evs) != 1 || !strings.Contains(evs[0].Method, "the server holds seq 1") {
		t.Fatalf("two claims of one kind: %+v", evs)
	}
	serve(proto.SettingList{}.Marshal())
	if evs := rollbacks(); len(evs) != 2 || !strings.Contains(evs[1].Method, "holds no thresholds setting") {
		t.Fatalf("another kind: %+v", evs)
	}
	serve(answers[2]) // the genuine one: the rollback is over
	serve(answers[1])
	if evs := rollbacks(); len(evs) != 3 || !strings.Contains(evs[2].Method, "the server holds seq 2") {
		t.Fatalf("a rollback after one ended: %+v", evs)
	}
}

// TestRulesBase (T6-1): what a thresholds change is built on. Verified:
// the applied rules. Unverified only for the roles at their log size:
// the stricter of the high-water mark and the defaults, rule by rule, at
// the claimed sequence, with a prompt line; a claim below the high-water
// mark is a rollback. Any other failure, or a rollback: refused.
func TestRulesBase(t *testing.T) {
	seen := proto.Setting{TeamID: [16]byte{1}, Kind: proto.SettingAlertRules, Seq: 3, LogSize: 5, Rules: proto.DefaultRules()}
	seen.Rules[0].N, seen.Rules[0].Window = 30, 7200 // n looser, window stricter than the defaults
	seenBody := seen.Marshal()
	claim := seen
	claim.Seq = 4
	claim.Rules = slices.Clone(seen.Rules)
	claim.Rules[0].N = 1 // a claim's values are never built on
	noHist := &client.VerifiedSetting{Setting: claim, Body: claim.Marshal(), Unverified: true, NoHistory: true, Reason: "roles unknown"}

	rv := &rulesView{applied: noHist, seen: &seen}
	rv.rollback = rulesRollback(rv.seen, seenBody, rv.applied)
	rules, seq, note, err := rulesBase(rv)
	if err != nil || seq != 4 || rules[0].N != 20 || rules[0].Window != 7200 || !strings.HasPrefix(note, "base: not verified (roles unknown)") {
		t.Fatalf("no history: %+v %d %q %v", rules, seq, note, err)
	}
	if rules, _, _, err := rulesBase(&rulesView{applied: noHist}); err != nil || !slices.Equal(rules, proto.DefaultRules()) {
		t.Fatalf("no history, no high-water mark: %+v %v", rules, err)
	}
	older := *noHist
	older.Setting.Seq = 2
	if r := rulesRollback(&seen, seenBody, &older); !strings.Contains(r, "seq 2; this computer verified seq 3") {
		t.Fatalf("an older claim: %q", r)
	}
	verified := &client.VerifiedSetting{Setting: seen, Body: seenBody}
	looser := *verified
	looser.Setting.Seq = 4
	looser.Setting.Rules = slices.Clone(seen.Rules)
	looser.Setting.Rules[0].Window = 3600
	for name, c := range map[string]struct {
		rv   *rulesView
		want string
	}{
		"other failure": {&rulesView{applied: &client.VerifiedSetting{Unverified: true, Reason: "bad"}}, "do not verify (bad)"},
		"older":         {&rulesView{applied: &older, seen: &seen, rollback: rulesRollback(&seen, seenBody, &older)}, "rolled back"},
		"looser":        {&rulesView{applied: &looser, seen: &seen, rollback: rulesRollback(&seen, seenBody, &looser)}, "request-burst looser than seq 3"},
		"none served":   {&rulesView{seen: &seen, rollback: rulesRollback(&seen, seenBody, nil)}, "holds no thresholds setting"},
	} {
		if _, _, _, err := rulesBase(c.rv); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	floor := *verified
	floor.Unverified, floor.BelowFloor, floor.Reason = true, true, "request-burst is looser than its default"
	if r := rulesRollback(nil, nil, &floor); r != floor.Reason {
		t.Fatalf("below the floor, no mark: %q", r)
	}
	back := *verified
	back.Setting.Seq, back.Setting.LogSize = 4, 4
	if r := rulesRollback(&seen, seenBody, &back); !strings.Contains(r, "signed at log size 4, before seq 3") {
		t.Fatalf("backdated past the mark: %q", r)
	}
	other := *verified
	other.Body = append(slices.Clone(seenBody[:len(seenBody)-1]), seenBody[len(seenBody)-1]^1)
	if r := rulesRollback(&seen, seenBody, &other); !strings.Contains(r, "another setting at seq 3") {
		t.Fatalf("another body at the same seq: %q", r)
	}
	if r := rulesRollback(&seen, seenBody, verified); r != "" {
		t.Fatalf("the same setting: %q", r)
	}
}
