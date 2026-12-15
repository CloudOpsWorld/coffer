package agent

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/team/client"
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
	if len(rs) == 0 || rs[len(rs)-1] != p.Reason {
		w.t.Fatalf("%s prompted %q, previewed %q", op, rs, p.Reason)
	}
	return b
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
	if !hasLine(p.Details, "witnesses (quorum 1)", client.KeyFingerprint(w.f.WitnessKeys()[0])) {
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
	if !hasLine(p.Details, `first founder "alice": fingerprint `+aFP["fingerprint"]+" ") {
		t.Fatalf("found-join details %q, want alice's fingerprint %s in full", p.Details, aFP["fingerprint"])
	}
	if strings.Contains(hw.ComposePrompt(hw.Prompt{Reason: p.Reason}, 256), aFP["fingerprint"]) {
		t.Fatalf("the found-join prompt shows the whole fingerprint: the test no longer shows the gap")
	}
	answer := w.shown("bob", "team-found-join", map[string]string{"name": "bob"}, code, p, &bFP)
	p = w.preview("alice", "team-found-finish", nil, answer)
	if !hasLine(p.Details, `second founder "bob": fingerprint `+bFP["fingerprint"]+" ") || !hasLine(p.Details, `you ("alice"): fingerprint `+aFP["fingerprint"]+" ") {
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
		{"item: k [team item", "(id " + item + "), version 1"},
		{`grantee: "carol", fingerprint ` + reqs[0].Fingerprint},
		{"rights: use", "2 uses"},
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
	if !hasLine(p.Details, "newcomer's fingerprint: "+joins[0].Fingerprint+" ") {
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
	if !hasLine(p.Details, "change: ", `"dev"`) || !hasLine(p.Details, `proposed by "alice"`) {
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
	if !hasLine(p.Details, "rights: use; 3 uses") || !hasLine(p.Details, "duration: for 1h0m0s, ending no later than ") {
		t.Fatalf("joining approve details %q", p.Details)
	}
	var g map[string]any
	w.shown("bob", "team-approve", args, nil, p, &g)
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
