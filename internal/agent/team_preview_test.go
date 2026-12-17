package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/team/client"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
)

// preview runs team-preview of op as name and checks it raised no prompt.
func (w *teamWorld) preview(name, op string, args map[string]string, secret []byte) PromptPreview {
	w.t.Helper()
	n := len(w.gates[name].prompted())
	a := map[string]string{"op": op}
	maps.Copy(a, args)
	var p PromptPreview
	w.do(name, "team-preview", a, secret, &p)
	if got := len(w.gates[name].prompted()); got != n {
		w.t.Fatalf("team-preview of %s raised a prompt", op)
	}
	if p.Digest == "" || p.Reason == "" {
		w.t.Fatalf("preview of %s: %+v", op, p)
	}
	return p
}

// shown runs op as name with the preview's digest and checks the prompt
// it raised is the one previewed.
func (w *teamWorld) shown(name, op string, args map[string]string, secret []byte, p PromptPreview, out any) []byte {
	w.t.Helper()
	a := map[string]string{"shown": p.Digest}
	maps.Copy(a, args)
	b := w.do(name, op, a, secret, out)
	rs := w.gates[name].prompted()
	if len(rs) == 0 || rs[len(rs)-1] != hw.CleanText(p.Reason) { // the prompt: the preview, capped
		w.t.Fatalf("%s prompted %q, previewed %q", op, rs, p.Reason)
	}
	return b
}

// hasPrefix: a line of ls starts with prefix (a value on its own line).
func hasPrefix(ls []string, prefix string) bool {
	for _, l := range ls {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func hasLine(ls []string, subs ...string) bool {
	for _, l := range ls {
		all := true
		for _, s := range subs {
			all = all && strings.Contains(l, s)
		}
		if all {
			return true
		}
	}
	return false
}

// TestTeamPreviewFounding: the founders' fingerprints, which the OS prompt
// cuts (hw.PromptReasonMax), are in each founder's team-preview in full,
// before any prompt, and are the ones the other founder's agent made.
func TestTeamPreviewFounding(t *testing.T) {
	w := newTeamWorld(t)
	w.agent("alice", nil)
	w.agent("bob", nil)
	sec := encodeParts([]Part{{Name: "token", Value: w.f.Token[:]}, {Name: "knock", Value: w.f.BootKnock}})
	args := map[string]string{"name": "alice", "team": "acme", "server": w.f.Addr,
		"node": client.B64.EncodeToString(w.f.Node), "witnesses": client.B64.EncodeToString(w.f.WitnessKeys()[0]), "quorum": "1"}
	p := w.preview("alice", "team-found-start", args, sec)
	if !hasLine(p.Details, "witness key: "+client.KeyFingerprint(w.f.WitnessKeys()[0])) || !hasLine(p.Details, "witness quorum: 1 of 1") {
		t.Fatalf("found-start details %q", p.Details)
	}
	if _, err := w.cl["alice"].Team("team-status", nil, nil, nil); err == nil {
		t.Fatal("a preview of team-found-start made a team identity")
	}
	var aFP, bFP map[string]string
	code := w.shown("alice", "team-found-start", args, sec, p, &aFP)
	if len(aFP["fingerprint"]) < 20 {
		t.Fatalf("found-start answered fingerprint %q", aFP)
	}
	p = w.preview("bob", "team-found-join", map[string]string{"name": "bob"}, code)
	if !hasPrefix(p.Details, "first founder's fingerprint: "+aFP["fingerprint"]+" ") {
		t.Fatalf("found-join details %q, want alice's fingerprint %s in full", p.Details, aFP["fingerprint"])
	}
	if strings.Contains(hw.ComposePrompt(hw.Prompt{Reason: p.Reason}, 256), aFP["fingerprint"]) {
		t.Fatalf("the found-join prompt shows the whole fingerprint: the test no longer shows the gap")
	}
	answer := w.shown("bob", "team-found-join", map[string]string{"name": "bob"}, code, p, &bFP)
	p = w.preview("alice", "team-found-finish", nil, answer)
	if !hasPrefix(p.Details, "second founder's fingerprint: "+bFP["fingerprint"]+" ") || !hasPrefix(p.Details, "your fingerprint: "+aFP["fingerprint"]+" ") {
		t.Fatalf("found-finish details %q, want bob's %s and alice's %s", p.Details, bFP["fingerprint"], aFP["fingerprint"])
	}
	w.shown("alice", "team-found-finish", nil, answer, p, nil)
}

// TestTeamPreviewApprove: team-approve's preview names the item, version,
// grantee and fingerprint, rights, uses, duration and reason in full; a
// shown digest that is not the prompt's is refused before any prompt; the
// right one raises exactly the prompt previewed.
func TestTeamPreviewApprove(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("k", "x")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "30m", "reason": "deploy"}, nil, &rq)
	w.sync("alice")
	var reqs []RequestInfo
	w.do("alice", "team-requests", nil, nil, &reqs)
	if len(reqs) != 1 {
		t.Fatalf("requests %+v", reqs)
	}
	args := map[string]string{"request": rq["request"], "duration": "30m", "uses": "2", "reason": "fix the db"}
	p := w.preview("alice", "team-approve", args, nil)
	for _, want := range [][]string{
		{"item id: " + item},
		{"version: 1"},
		{"grantee's fingerprint: " + reqs[0].Fingerprint},
		{`grantee's name: "carol"`},
		{"rights: use"},
		{"uses: 2 uses"},
		{"duration: for 30m0s"},
		{`their reason: "deploy"`},
		{`your reason: "fix the db"`},
	} {
		if !hasLine(p.Details, want...) {
			t.Fatalf("approve details %q, want a line with %q", p.Details, want)
		}
	}
	n := len(w.gates["alice"].prompted())
	bad := maps.Clone(args)
	bad["shown"] = strings.Repeat("0", 64)
	if _, err := w.cl["alice"].Team("team-approve", bad, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve with another digest: %v, want ErrConflict", err)
	}
	if len(w.gates["alice"].prompted()) != n {
		t.Fatal("approve with another digest raised its prompt")
	}
	w.shown("alice", "team-approve", args, nil, p, nil)
}

// TestTeamPreviewEveryOp: for every other op the CLI previews, the digest
// of the preview is the one the real run confirms when nothing moved in
// between (no ErrConflict), and the prompt is the one previewed: invite,
// invite-cancel, join, admit (propose and co-sign steps), propose and
// cosign, a first and a joining approval (k = 2), revoke, and an abandon.
func TestTeamPreviewEveryOp(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	code := w.shown("alice", "team-invite", nil, nil, w.preview("alice", "team-invite", nil, nil), nil)
	spare := w.do("alice", "team-invite", nil, nil, nil)
	w.shown("alice", "team-invite-cancel", nil, spare, w.preview("alice", "team-invite-cancel", nil, spare), nil)
	w.agent("erin", nil)
	args := map[string]string{"name": "erin"}
	w.shown("erin", "team-join", args, code, w.preview("erin", "team-join", args, code), nil)
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 1 {
		t.Fatalf("joins %+v", joins)
	}
	args = map[string]string{"join": joins[0].ID, "fingerprint": joins[0].Fingerprint, "scope": "ops"}
	p := w.preview("alice", "team-admit", args, nil)
	if !hasPrefix(p.Details, "newcomer's fingerprint: "+joins[0].Fingerprint+" ") {
		t.Fatalf("admit details %q", p.Details)
	}
	w.shown("alice", "team-admit", args, nil, p, nil)
	w.sync("bob")
	w.shown("bob", "team-admit", args, nil, w.preview("bob", "team-admit", args, nil), nil)
	w.f.CoSign()
	w.sync("alice", "bob", "erin")

	var pi PendingInfo
	args = map[string]string{"change": "scope-create", "scope": "dev"}
	w.shown("alice", "team-propose", args, nil, w.preview("alice", "team-propose", args, nil), &pi)
	w.sync("bob")
	args = map[string]string{"id": pi.ID}
	p = w.preview("bob", "team-cosign", args, nil)
	if !hasLine(p.Details, `scope: "dev"`) || !hasLine(p.Details, `proposed by: "alice"`) {
		t.Fatalf("cosign details %q", p.Details)
	}
	w.shown("bob", "team-cosign", args, nil, p, nil)
	w.f.CoSign()
	w.sync("alice", "bob")

	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob", "dave")
	args = map[string]string{"request": rid, "duration": "1h", "uses": "3", "reason": "first"}
	w.shown("alice", "team-approve", args, nil, w.preview("alice", "team-approve", args, nil), nil)
	w.sync("bob")
	args = map[string]string{"request": rid, "duration": "1h", "join": "1", "reason": "second"}
	p = w.preview("bob", "team-approve", args, nil)
	if !hasLine(p.Details, "uses: 3 uses") || !hasLine(p.Details, "duration: for 1h0m0s, ending no later than ") ||
		!hasLine(p.Details, `their reason: "deploy"`) {
		t.Fatalf("joining approve details %q", p.Details)
	}
	var g map[string]any
	w.shown("bob", "team-approve", args, nil, p, &g)
	// A request not in bob's inbox, joined through its pending grant: its
	// reason is withheld before the prompt, as team-requests withholds it.
	other := w.request("carol", item, "alice", "dave")
	w.do("alice", "team-approve", map[string]string{"request": other, "duration": "1h", "reason": "first"}, nil, nil)
	// bob does not sync: the request is not in his inbox.
	jargs := map[string]string{"request": other, "duration": "1h", "join": "1", "reason": "second"}
	jp := w.preview("bob", "team-approve", jargs, nil)
	if !hasLine(jp.Details, "their reason: not shown") || strings.Contains(jp.Reason, "deploy") || hasLine(jp.Details, "deploy") {
		t.Fatalf("join from outside the inbox: reason %q details %q", jp.Reason, jp.Details)
	}
	gid, _ := g["grant"].(string)
	w.sync("alice")
	args = map[string]string{"grant": gid}
	w.shown("alice", "team-revoke", args, nil, w.preview("alice", "team-revoke", args, nil), nil)

	args = map[string]string{"abandon": "1"}
	w.shown("erin", "team-reset", args, nil, w.preview("erin", "team-reset", args, nil), nil)
	if _, err := w.cl["erin"].Team("team-status", nil, nil, nil); err == nil {
		t.Fatal("erin's identity outlived the abandon")
	}
}

// TestTeamPreviewNotCut: a preview is never cut, and a chosen name cannot
// push a fingerprint out or imitate one: co-signing "make <member> a team
// admin" for a member whose name is quotes and a fake "(fingerprint ...)"
// shows the real fingerprint on a line of its own, the name escaped, and
// the whole description, past 256 characters. The digest binds every
// detail.
func TestTeamPreviewNotCut(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	name := strings.Repeat(`"`, 80) + " (fingerprint AAAA-BBBB-CCCC)"
	code := w.do("alice", "team-invite", nil, nil, nil)
	w.agent("carol", nil)
	w.do("carol", "team-join", map[string]string{"name": name}, code, nil)
	w.sync("alice")
	var joins []JoinInfo
	w.do("alice", "team-admit-list", nil, nil, &joins)
	if len(joins) != 1 {
		t.Fatalf("joins %+v", joins)
	}
	w.admitJoin(joins[0], "ops")
	w.f.CoSign()
	w.sync("alice", "bob", "carol")
	var key [32]byte
	st := w.session("alice").c.State()
	for id, m := range st.Members {
		if m.Name == name {
			key = id
		}
	}
	fp := joins[0].Fingerprint
	args := map[string]string{"change": "team-admin-add", "member": hex.EncodeToString(key[:])}
	p := w.preview("alice", "team-propose", args, nil)
	if !slices.Contains(p.Details, "member fingerprint: "+fp) || !hasPrefix(p.Details, `member name: "\"\"`) {
		t.Fatalf("details %q, want the fingerprint %s on its own line and the name escaped", p.Details, fp)
	}
	words := p.Details[len(p.Details)-1]
	if n := len([]rune(words)); n <= 256 || !strings.Contains(words, fp) {
		t.Fatalf("the description (%d runes) %q: want it whole, with %s", n, words, fp)
	}
	a := promptPreview("i", "r", []string{"member fingerprint: " + fp})
	b := promptPreview("i", "r", []string{"member fingerprint: " + otherFirst(fp)})
	if a.Digest == b.Digest {
		t.Fatal("the digest does not bind the fingerprint")
	}
	if c := promptPreview("i", "r", []string{"x\ny: fake\u202e"}); c.Details[0] != "x?y: fake?" {
		t.Fatalf("a newline or bidi override kept: %q", c.Details[0])
	}
}

// TestCosignPreviewSignatures (PF3-1): a co-sign's preview names the
// signatures so far and the count needed, with each signer's fingerprint
// on a line of its own and the names at the end; a co-signature that
// lands between the preview and the run changes the digest, so the run
// is refused (ErrConflict) before its prompt and signs nothing. A
// co-sign short of the count answers pending, the last one applies.
func TestCosignPreviewSignatures(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "carol"})
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "dave"})
	w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "3"})
	// The agent proposes no group change yet: alice's client does.
	g := [16]byte{0xa0, 1}
	propose := func(kind teamlog.Kind, build func(h teamlog.Header) []byte) string {
		t.Helper()
		pc, err := w.session("alice").c.Propose(context.Background(), kind, build)
		if err != nil {
			t.Fatalf("propose %v: %v", kind, err)
		}
		return hex.EncodeToString(pc.ID[:])
	}
	id := propose(teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
		return teamlog.GroupCreate{Header: h, GroupID: g, Scope: "ops", Name: "oncall"}.Marshal()
	})
	w.sync("bob")
	var out struct {
		Applied  bool   `json:"applied"`
		Have     int    `json:"have"`
		Need     int    `json:"need"`
		LogEntry uint64 `json:"log_entry"`
	}
	w.do("bob", "team-cosign", map[string]string{"id": id}, nil, &out)
	if !out.Applied || out.Have != 2 || out.Need != 2 || out.LogEntry == 0 {
		t.Fatalf("group create co-sign: %+v", out)
	}
	w.f.CoSign()
	w.sync("alice", "bob", "carol", "dave")
	st := w.session("alice").c.State()
	var carol [32]byte
	for k, m := range st.Members {
		if m.Name == "carol" {
			carol = k
		}
	}
	id = propose(teamlog.KindGroupMembers, func(h teamlog.Header) []byte {
		return teamlog.GroupMembers{Header: h, GroupID: g, Add: [][32]byte{carol}}.Marshal()
	})
	alice := w.session("alice").c.Keys().KeyID()
	afp := identity.Fingerprint(st.TeamID, st.Members[alice].Public)
	w.sync("bob", "dave")
	if ps := w.pending("bob"); len(ps) != 1 || ps[0].Have != 1 || ps[0].Need != 3 || !slices.Equal(ps[0].Signed, []string{"alice"}) {
		t.Fatalf("pending %+v", ps)
	}
	args := map[string]string{"id": id}
	p := w.preview("bob", "team-cosign", args, nil)
	if len(p.Details) < 2 || p.Details[0] != "signatures: 2 of 3 with yours" || p.Details[1] != "signed by: "+afp ||
		!strings.HasSuffix(p.Details[len(p.Details)-1], `"alice"`) {
		t.Fatalf("bob's cosign details %q", p.Details)
	}
	dp := w.preview("dave", "team-cosign", args, nil)
	if dp.Details[0] != "signatures: 2 of 3 with yours" {
		t.Fatalf("dave's cosign details %q", dp.Details)
	}
	out = struct {
		Applied  bool   `json:"applied"`
		Have     int    `json:"have"`
		Need     int    `json:"need"`
		LogEntry uint64 `json:"log_entry"`
	}{}
	w.shown("bob", "team-cosign", args, nil, p, &out)
	if out.Applied || out.Have != 2 || out.Need != 3 {
		t.Fatalf("bob's co-sign: %+v", out)
	}
	// bob's co-signature landed after dave's preview: dave's run with the
	// digest he was shown is refused before any prompt, and signs nothing.
	w.sync("dave")
	n := w.prompts("dave")
	a := map[string]string{"shown": dp.Digest, "id": id}
	if _, err := w.cl["dave"].Team("team-cosign", a, nil, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("dave's stale co-sign: %v, want ErrConflict", err)
	}
	if w.prompts("dave") != n {
		t.Fatal("dave was prompted")
	}
	if ps := w.pending("dave"); len(ps) != 1 || ps[0].Have != 2 || !slices.Equal(ps[0].Signed, []string{"alice", "bob"}) &&
		!slices.Equal(ps[0].Signed, []string{"bob", "alice"}) {
		t.Fatalf("after the refused run: %+v", ps)
	}
	// Shown again, dave's co-sign is the third and applies the add.
	dp = w.preview("dave", "team-cosign", args, nil)
	if dp.Details[0] != "signatures: 3 of 3 with yours" || !hasPrefix(dp.Details, "signed by: "+afp) {
		t.Fatalf("dave's second preview %q", dp.Details)
	}
	w.shown("dave", "team-cosign", args, nil, dp, &out)
	if !out.Applied || out.Have != 3 || out.Need != 3 || out.LogEntry == 0 {
		t.Fatalf("dave's co-sign: %+v", out)
	}
	w.f.CoSign()
	w.sync("alice")
	if !w.session("alice").c.State().InGroup(g, carol) {
		t.Fatal("carol not added")
	}
}

// otherFirst returns s with its first byte replaced by one that always
// differs from it, so the result never equals s.
func otherFirst(s string) string {
	c := byte('A')
	if s[0] == c {
		c = 'B'
	}
	return string(c) + s[1:]
}

// TestAgentAlertRulesSetPrompt (P6-9, P6-14): team-alert-rules-set raises
// one prompt whose details are the change, the rule, each of its fields
// (old → new where it changes) and the sequence, one per line; the two
// team admins who run the same command build byte-equal bodies, and the
// second applies it. team-alert-rules then lists it, verified.
func TestAgentAlertRulesSetPrompt(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	args := map[string]string{"rule": "request-burst", "n": "10"}
	p := w.preview("alice", "team-alert-rules-set", args, nil)
	want := []string{"change: alert thresholds", "rule: request-burst", "n: 20 → 10", "window: 3600 s", "seq: 1"}
	if !slices.Equal(p.Details, want) {
		t.Fatalf("details %q, want %q", p.Details, want)
	}
	before := len(w.gates["alice"].prompted())
	var a, b map[string]any
	w.shown("alice", "team-alert-rules-set", args, nil, p, &a)
	if n := len(w.gates["alice"].prompted()) - before; n != 1 {
		t.Fatalf("%d prompts, want 1", n)
	}
	if a["applied"] != false || a["have"] != float64(1) || a["need"] != float64(2) {
		t.Fatalf("alice's answer %+v", a)
	}
	w.sync("bob")
	pb := w.preview("bob", "team-alert-rules-set", args, nil)
	if !slices.Equal(pb.Details, want) {
		t.Fatalf("bob's details %q", pb.Details)
	}
	w.shown("bob", "team-alert-rules-set", args, nil, pb, &b)
	if b["applied"] != true || a["body"] == "" || a["body"] != b["body"] {
		t.Fatalf("bob's answer %+v; alice's body %v", b, a["body"])
	}
	var info AlertRulesInfo
	w.do("alice", "team-alert-rules", nil, nil, &info)
	if info.Seq != 1 || info.Unverified != "" || len(info.Rules) != 5 || info.Rules[0].Rule != "request-burst" || info.Rules[0].N != 10 ||
		info.Rules[0].Default || !info.Rules[1].Default || len(info.Signers) != 2 || len(info.Pending) != 0 {
		t.Fatalf("rules %+v", info)
	}
	// The next change waits with alice's signature.
	w.do("alice", "team-alert-rules-set", map[string]string{"rule": "late-use", "share": "70"}, nil, nil)
	w.do("bob", "team-alert-rules", nil, nil, &info)
	if len(info.Pending) != 1 || info.Pending[0].Seq != 2 || info.Pending[0].Have != 1 || info.Pending[0].Need != 2 ||
		!slices.Equal(info.Pending[0].Changes, []string{"late-use share: 80 % → 70 %"}) || !slices.Equal(info.Pending[0].Signers, []string{"alice"}) {
		t.Fatalf("pending %+v", info.Pending)
	}
	// Once applied, every team admin is alerted.
	w.do("bob", "team-alert-rules-set", map[string]string{"rule": "late-use", "share": "70"}, nil, nil)
	w.sync("alice")
	var al struct {
		Alerts []AlertInfo `json:"alerts"`
	}
	w.do("alice", "team-alerts", nil, nil, &al)
	if len(al.Alerts) != 2 || al.Alerts[0].Rule != "setting-changed" || al.Alerts[0].Note != "seq 2: late-use share 80→70" {
		t.Fatalf("alerts %+v", al.Alerts)
	}
}

// TestAgentLooseningRefusedBeforePrompt (P6-9): a looser threshold, a
// field the rule lacks, a value out of bounds, a change of nothing and a
// different change while one waits are each refused before any prompt.
func TestAgentLooseningRefusedBeforePrompt(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	before := len(w.gates["alice"].prompted())
	for _, c := range []struct {
		args map[string]string
		want string
	}{
		{map[string]string{"rule": "request-burst", "n": "21"}, "loosening an alert threshold needs security keys (plan 4)"},
		{map[string]string{"rule": "request-burst", "window": "600"}, "loosening"},
		{map[string]string{"rule": "off-hours", "window": "600"}, "window"},
		{map[string]string{"rule": "request-burst", "n": "2"}, "outside"},
		{map[string]string{"rule": "request-burst", "n": "20"}, "changes nothing"},
		{map[string]string{"rule": "stuck-tier", "n": "2"}, "rule"},
		{map[string]string{"rule": "request-burst"}, "a field"},
	} {
		if _, err := w.cl["alice"].Team("team-alert-rules-set", c.args, nil, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	w.do("bob", "team-alert-rules-set", map[string]string{"rule": "request-burst", "n": "10"}, nil, nil)
	if _, err := w.cl["alice"].Team("team-alert-rules-set", map[string]string{"rule": "request-burst", "n": "12"}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "another change is waiting") {
		t.Errorf("a different change while one waits: %v", err)
	}
	if n := len(w.gates["alice"].prompted()) - before; n != 0 {
		t.Fatalf("%d prompts, want 0", n)
	}
}
