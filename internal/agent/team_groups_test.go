package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/team/client"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
	"coffer/internal/vault"
)

// groupedApproval is the signed approval sa with its body moved to group
// (rekey 2) and grant id; the signature no longer holds, which loadGrant
// does not check (the client revalidates every grant at sync).
func groupedApproval(t *testing.T, signed []byte, grant [16]byte, group [16]byte) []byte {
	t.Helper()
	sa, err := wire.UnmarshalSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		t.Fatal(err)
	}
	app.GrantID, app.Group, app.GroupRekey, app.GroupKeyHash = grant, group, 2, [32]byte{0x5a}
	sa.Body = app.Marshal()
	return sa.Marshal()
}

// preGroupApproval is the signed approval with its body in the format
// before the group fields (P3-2): 52 bytes shorter.
func preGroupApproval(t *testing.T, signed []byte) []byte {
	t.Helper()
	sa, err := wire.UnmarshalSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		t.Fatal(err)
	}
	full := app.Marshal()
	var suf wire.Enc
	suf.Bytes(app.ReasonC)
	suf.Fixed(app.Approver[:])
	suf.Bytes(app.ShareToGrantee)
	tail := suf.Out()
	sa.Body = append(append([]byte{}, full[:len(full)-52-len(tail)]...), tail...)
	if _, err := items.UnmarshalApproval(sa.Body); err == nil {
		t.Fatal("the pre-group body decodes")
	}
	return sa.Marshal()
}

// loadGrantNamed runs loadGrant on carol's grant item for id (nil, false
// when there is none or it was dropped).
func loadGrantNamed(t *testing.T, w *teamWorld, id [16]byte) (*client.Grant, bool) {
	t.Helper()
	e := w.env["carol"]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	for _, it := range e.srv.v.Items() {
		if it.Type != vault.TypeTeamGrant || it.Name != teamGrantPrefix+hexID(id) {
			continue
		}
		return loadGrant(e.srv.v, it)
	}
	t.Fatalf("no grant item for %x", id)
	return nil, false
}

func hexID(id [16]byte) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 32)
	for i, c := range id {
		b[2*i], b[2*i+1] = digits[c>>4], digits[c&15]
	}
	return string(b)
}

// TestLoadGrantGroupRoundTrip (PF3-7): a group grant persisted by
// teamPersistLocked loads back with its Group (from its approvals); a
// grant item whose approvals name different groups is dropped (the
// pre-group format: TestLoadGrantOldFormatDropped).
func TestLoadGrantGroupRoundTrip(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	w.grant("carol", item, "1h", "0")
	e := w.env["carol"]
	group := [16]byte{0xa0, 1}
	gid := [16]byte{0x9e, 1}
	mixed := [16]byte{0x9e, 2}

	e.srv.mu.Lock()
	ts := e.srv.team
	g := ts.c.Cache().List()[0]
	gg := g
	gg.GrantID, gg.Group = gid, group
	gg.Approvals = [][]byte{groupedApproval(t, g.Approvals[0], gid, group)}
	gg.A, gg.SealedW = nil, nil
	ts.c.Cache().Put(gg)
	err := e.srv.teamPersistLocked(e.srv.v, ts)
	// Two approvals of one grant, of two groups.
	if err == nil {
		err = putInternal(e.srv.v, nil, teamGrantPrefix+hexID(mixed), vault.TypeTeamGrant, map[string][]byte{
			"approval": b64(encodeGrantList([][]byte{groupedApproval(t, g.Approvals[0], mixed, group),
				groupedApproval(t, g.Approvals[0], mixed, [16]byte{0xa0, 2})})),
			"envelopes": b64(encodeGrantList([][]byte{g.Envelopes[0], g.Envelopes[0]})), "version": g.Version})
	}
	if err == nil {
		err = saveVault(e.srv.v)
	}
	e.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	lg, _ := loadGrantNamed(t, w, gid)
	if lg == nil || lg.Group != group || lg.GrantID != gid {
		t.Fatalf("the group grant after a reload: %+v", lg)
	}
	if lg, _ := loadGrantNamed(t, w, g.GrantID); lg == nil || lg.Group != ([16]byte{}) {
		t.Fatalf("the personal grant after a reload: %+v", lg)
	}
	if lg, _ := loadGrantNamed(t, w, mixed); lg != nil {
		t.Fatal("a grant whose approvals name two groups was loaded")
	}
}

// ---- Task 9: group proposals, requests, approvals, background jobs ----

// testGroupID is the id the tests' CLI "draws" for group oncall (PF3-2).
const testGroupID = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

func groupID(t *testing.T, h string) [16]byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		t.Fatalf("group id %q", h)
	}
	return [16]byte(b)
}

// keyOf is name's key id.
func (w *teamWorld) keyOf(name string) [32]byte {
	w.t.Helper()
	return w.session(name).c.Keys().KeyID()
}

// sortedKeys is the key ids of names, ascending (a GroupMembers list).
func (w *teamWorld) sortedKeys(names ...string) [][32]byte {
	var out [][32]byte
	for _, n := range names {
		out = append(out, w.keyOf(n))
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// makeGroup has alice and bob create group oncall in scope ops (id
// testGroupID) and add members.
func (w *teamWorld) makeGroup(members ...string) {
	w.t.Helper()
	w.govern("alice", "bob", map[string]string{"change": "group-create", "scope": "ops", "group": "oncall", "id": testGroupID})
	if len(members) > 0 {
		w.govern("alice", "bob", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": strings.Join(members, ",")})
	}
}

// groupKeyEvents is name's team-group-key events done (Decision allow).
func (w *teamWorld) groupKeyEvents(name string) []audit.Event {
	var out []audit.Event
	for _, e := range w.eventsLocked(name) {
		if e.Kind == audit.KindTeamGroupKey && e.Decision == "allow" {
			out = append(out, e)
		}
	}
	return out
}

// groupJobsNow syncs names and runs their group key jobs (teamGroupJobs,
// as the loop does after a sync) until none has anything left.
func (w *teamWorld) groupJobsNow(names ...string) {
	w.t.Helper()
	for range 8 {
		done := 0
		for _, n := range names {
			w.sync(n)
			before := len(w.groupKeyEvents(n))
			w.env[n].srv.teamGroupJobs(w.session(n))
			done += len(w.groupKeyEvents(n)) - before
		}
		if done == 0 {
			return
		}
	}
}

// groups is name's team-groups.
func (w *teamWorld) groups(name string, args map[string]string) []GroupInfo {
	w.t.Helper()
	var l []GroupInfo
	w.do(name, "team-groups", args, nil, &l)
	return l
}

// TestAgentGroupPropose: group-create (with id) and group-members return
// pending changes whose Change is client.Describe's text; after the
// co-signatures team-groups shows the group and its members; group-delete
// is described too.
func TestAgentGroupPropose(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	gid := groupID(t, testGroupID)
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "group-create", "scope": "ops", "group": "oncall", "id": testGroupID}, nil, &p)
	ts := w.session("alice")
	want := ts.c.Describe(ts.c.State(), teamlog.Entry{Kind: teamlog.KindGroupCreate, Body: teamlog.GroupCreate{GroupID: gid, Scope: "ops", Name: "oncall"}.Marshal()})
	if p.Change != want || want != `create group "oncall" in scope "ops"` || p.Need != 2 {
		t.Fatalf("group-create pending %+v, want change %q", p, want)
	}
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("alice", "bob", "carol", "dave")
	w.do("alice", "team-propose", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": "dave, carol"}, nil, &p)
	want = ts.c.Describe(ts.c.State(), teamlog.Entry{Kind: teamlog.KindGroupMembers,
		Body: teamlog.GroupMembers{GroupID: gid, Add: w.sortedKeys("carol", "dave")}.Marshal()})
	if p.Change != want || !strings.Contains(want, `ops/oncall: add "carol", "dave"`) {
		t.Fatalf("group-members pending %q, want %q", p.Change, want)
	}
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("alice", "bob", "carol", "dave")
	gs := w.groups("carol", nil)
	if len(gs) != 1 {
		t.Fatalf("team-groups %+v", gs)
	}
	g := gs[0]
	if g.ID != testGroupID || g.Scope != "ops" || g.Name != "oncall" || !slices.Equal(g.Members, []string{"carol", "dave"}) || !g.Member ||
		g.Rekey != 0 || g.Approvers != 2 || g.NeedK != 1 || g.KeyReady != nil {
		t.Fatalf("team-groups %+v", g)
	}
	if gs := w.groups("alice", map[string]string{"scope": "ops"}); len(gs) != 1 || gs[0].Member {
		t.Fatalf("alice's team-groups %+v", gs)
	}
	if _, err := w.cl["alice"].Team("team-groups", map[string]string{"scope": "nope"}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team-groups of an unknown scope: %v", err)
	}
	w.do("alice", "team-propose", map[string]string{"change": "group-delete", "scope": "ops", "group": "ONCALL"}, nil, &p)
	if p.Change != "delete group ops/oncall (its grants stop)" {
		t.Fatalf("group-delete pending %q", p.Change)
	}
	if _, err := w.cl["alice"].Team("team-propose", map[string]string{"change": "group-delete", "scope": "ops", "group": "nope"}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("group-delete of an unknown group: %v", err)
	}
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("alice")
	if gs := w.groups("alice", nil); len(gs) != 0 {
		t.Fatalf("team-groups after the delete %+v", gs)
	}
	// A tombstoned id is refused by the log's rules before the prompt.
	before := w.prompts("alice")
	_, err := w.cl["alice"].Team("team-propose", map[string]string{"change": "group-create", "scope": "ops", "group": "oncall2", "id": testGroupID}, nil, nil)
	if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), "already used") || w.prompts("alice") != before {
		t.Fatalf("re-creating a deleted group's id: %v (%d prompts)", err, w.prompts("alice")-before)
	}
}

// TestAgentGroupCreatePreviewStable (PF3-2): two team-preview runs of
// group-create with the same args give the same digest, naming the Arg's
// id; the real run with that digest proposes. Without a valid id it is a
// bad request and nothing is proposed or prompted.
func TestAgentGroupCreatePreviewStable(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	args := map[string]string{"change": "group-create", "scope": "ops", "group": "oncall", "id": testGroupID}
	p1 := w.preview("alice", "team-propose", args, nil)
	p2 := w.preview("alice", "team-propose", args, nil)
	if p1.Digest != p2.Digest || !hasLine(p1.Details, "group id: "+testGroupID) {
		t.Fatalf("previews %+v and %+v", p1, p2)
	}
	before := w.prompts("alice")
	for _, id := range []string{"", "zz", testGroupID[:30], strings.Repeat("0", 32), testGroupID + "00"} {
		bad := maps.Clone(args)
		if id == "" {
			delete(bad, "id")
		} else {
			bad["id"] = id
		}
		if _, err := w.cl["alice"].Team("team-propose", bad, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("group-create with id %q: %v", id, err)
		}
		pa := maps.Clone(bad)
		pa["op"] = "team-propose"
		if _, err := w.cl["alice"].Team("team-preview", pa, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("preview of group-create with id %q: %v", id, err)
		}
	}
	if w.prompts("alice") != before {
		t.Fatal("a group-create without a valid id prompted")
	}
	var ps []PendingInfo
	w.do("bob", "team-pending", nil, nil, &ps)
	if len(ps) != 0 {
		t.Fatalf("pending %+v", ps)
	}
	var p PendingInfo
	w.shown("alice", "team-propose", args, nil, p1, &p)
	w.do("bob", "team-pending", nil, nil, &ps)
	if len(ps) != 1 || ps[0].ID != p.ID {
		t.Fatalf("pending %+v, proposed %+v", ps, p)
	}
}

// TestAgentGroupMembersPreview: the preview details of a group-members
// change are client.DescribeFields' lines, then "in words: " + Describe.
func TestAgentGroupMembersPreview(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	w.makeGroup("carol")
	args := map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": "dave", "remove": "carol"}
	p := w.preview("alice", "team-propose", args, nil)
	ts := w.session("alice")
	st := ts.c.State()
	e := teamlog.Entry{Kind: teamlog.KindGroupMembers, Body: teamlog.GroupMembers{GroupID: groupID(t, testGroupID),
		Add: w.sortedKeys("dave"), Remove: w.sortedKeys("carol")}.Marshal()}
	var want []string
	for _, l := range append(ts.c.DescribeFields(st, e), "in words: "+ts.c.Describe(st, e)) {
		want = append(want, hw.CleanFull(l))
	}
	if !slices.Equal(p.Details, want) || !hasLine(p.Details, "effect: re-keys the group") {
		t.Fatalf("details\n%q\nwant\n%q", p.Details, want)
	}
}

// TestAgentGroupAddThreeSigners (PF3-1, P3-20): in a scope with k = 3 an
// addition needs 3 admins: A proposes, B's co-signature leaves it pending
// (2 of 3), C's applies it, and team-groups lists the new member.
func TestAgentGroupAddThreeSigners(t *testing.T) {
	w := newKWorld(t, "sensitive", 2)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "carol"}) // N = 4
	w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "3"})
	w.makeGroup()
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": "carol"}, nil, &p)
	if p.Need != 3 || p.Have != 1 {
		t.Fatalf("proposed %+v", p)
	}
	var r map[string]any
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, &r)
	if r["applied"] != false || r["have"] != float64(2) || r["need"] != float64(3) {
		t.Fatalf("bob's co-sign %v", r)
	}
	w.do("dave", "team-cosign", map[string]string{"id": p.ID}, nil, &r)
	if r["applied"] != true {
		t.Fatalf("dave's co-sign %v", r)
	}
	w.f.CoSign()
	w.sync("alice")
	if gs := w.groups("alice", nil); len(gs) != 1 || !slices.Equal(gs[0].Members, []string{"carol"}) || gs[0].NeedK != 3 || gs[0].Approvers != 3 {
		t.Fatalf("team-groups %+v", gs)
	}
}

// TestAgentGroupRequestApprove: M1 asks for an item for the group; A's
// team-preview names the group id, its member count, its key's rekey and
// hash and the shared uses; the real run with that digest approves; M2
// opens the item after a sync.
func TestAgentGroupRequestApprove(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	item := w.put("db", "hunter2")
	w.makeGroup("carol", "dave")
	w.groupJobsNow("carol", "dave")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h", "reason": "deploy", "group": "oncall"}, nil, &rq)
	w.sync("alice")
	reqs := w.requests("alice")
	if len(reqs) != 1 || reqs[0].Group != "ops/oncall" {
		t.Fatalf("requests %+v", reqs)
	}
	args := map[string]string{"request": rq["request"], "duration": "1h"}
	p := w.preview("alice", "team-approve", args, nil)
	ts := w.session("alice")
	key, err := ts.c.GroupKey(t.Context(), groupID(t, testGroupID))
	if err != nil {
		t.Fatal(err)
	}
	h := key.Hash()
	for _, want := range []string{"group id: " + testGroupID, "group members now: 2", "members added later: get it too",
		"group key: rekey 0, hash " + hex.EncodeToString(h[:]),
		"uses: one use, shared by every member of the group, fetched from the server; a revoke takes effect at once",
		"requester's fingerprint: " + reqs[0].Fingerprint, `group name: "oncall"`} {
		if !slices.Contains(p.Details, want) {
			t.Fatalf("approve details %q, want the line %q", p.Details, want)
		}
	}
	if n := len(slices.DeleteFunc(slices.Clone(p.Details), func(l string) bool { return !strings.HasPrefix(l, "uses: ") })); n != 1 {
		t.Fatalf("approve details %q: %d uses lines", p.Details, n)
	}
	if !strings.HasPrefix(p.Details[0], "group id: ") || !strings.Contains(p.Reason, `give group "oncall" (scope "ops", 2 members now), requested by "carol"`) {
		t.Fatalf("approve preview %+v", p)
	}
	if _, err := w.cl["alice"].Team("team-approve", map[string]string{"request": rq["request"], "duration": "1h", "edit": "1"}, nil, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("an edit grant to a group: %v", err)
	}
	var out approveOut
	w.shown("alice", "team-approve", args, nil, p, &out)
	if out.Grant == "" || out.Approvals != 1 || out.Need != 1 {
		t.Fatalf("approve %+v", out)
	}
	w.sync("dave")
	if sec := w.do("dave", "team-get", map[string]string{"item": item}, nil, nil); string(sec) != string(tcontent("hunter2")) {
		t.Fatalf("dave's team-get %q", sec)
	}
	// M-8: the use record names the group, as the request and approve
	// records do.
	used := false
	for _, e := range w.eventsLocked("dave") {
		if e.Kind == audit.KindTeamUse && strings.Contains(e.Method, "for group ops/oncall ("+testGroupID+")") {
			used = true
		}
	}
	if !used {
		t.Fatalf("dave's team-use record does not name the group: %+v", w.eventsLocked("dave"))
	}
	var gl []GrantInfo
	w.do("dave", "team-grants", nil, nil, &gl)
	if len(gl) != 1 || gl[0].Group != "ops/oncall" {
		t.Fatalf("dave's grants %+v", gl)
	}
}

// TestAgentApproveInGroupNoPrompt (P3-6): an admin in the group (dave) is
// refused before any prompt, in a team-preview and a real run, each
// refusal audited once; with the group's key not made yet an admin
// outside it (alice) is refused before the prompt too.
func TestAgentApproveInGroupNoPrompt(t *testing.T) {
	w := newKWorld(t, "standard", 1)
	item := w.put("db", "hunter2")
	w.makeGroup("carol", "dave")
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h", "group": "oncall"}, nil, &rq)
	w.sync("alice", "dave")
	args := map[string]string{"request": rq["request"], "duration": "1h"}
	refusals := func(name string) int {
		n := 0
		for _, e := range w.eventsLocked(name) {
			if e.Kind == audit.KindDenied && strings.HasPrefix(e.Method, "team-approve") {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		who, detail string
	}{{"dave", "approver in the group"}, {"alice", "group key pending"}} {
		before, audited := w.prompts(c.who), refusals(c.who)
		pa := maps.Clone(args)
		pa["op"] = "team-approve"
		for i, run := range []func() error{
			func() error { _, err := w.cl[c.who].Team("team-preview", pa, nil, nil); return err },
			func() error { _, err := w.cl[c.who].Team("team-approve", args, nil, nil); return err },
		} {
			err := run()
			if !errors.Is(err, ErrTeam) || !strings.Contains(err.Error(), c.detail) {
				t.Fatalf("%s's approve (run %d): %v, want %q", c.who, i, err, c.detail)
			}
			if n := refusals(c.who) - audited; n != i+1 {
				t.Fatalf("%s's approve (run %d): %d refusals audited", c.who, i, n)
			}
		}
		if w.prompts(c.who) != before {
			t.Fatalf("%s's refused approve prompted", c.who)
		}
	}
}

// TestAgentBackgroundGroupKey (P3-14): after the group is made, its
// members' background loops make its key with no prompt, each job audited
// as team-group-key; team-groups keys=1 then says the key is ready.
func TestAgentBackgroundGroupKey(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	members := []string{"carol", "dave"}
	prompts := map[string]int{}
	for _, n := range members {
		prompts[n] = w.prompts(n)
	}
	w.makeGroup(members...)
	if gs := w.groups("alice", map[string]string{"keys": "1"}); len(gs) != 1 || gs[0].KeyReady == nil || *gs[0].KeyReady {
		t.Fatalf("team-groups before the key %+v", gs)
	}
	for _, n := range members {
		e, ts := w.env[n], w.session(n)
		go e.srv.teamLoop(ts, 20*time.Millisecond) // ends at the lock that ends the session
	}
	var ev []audit.Event
	deadline := time.Now().Add(30 * time.Second)
	for len(ev) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the background loop made no group key")
		}
		time.Sleep(20 * time.Millisecond)
		for _, n := range members {
			ev = append(ev, w.groupKeyEvents(n)...)
		}
	}
	if ev[0].Action != "key" || ev[0].Method != "group ops/oncall rekey 0: 2 wraps, 0 re-wraps" || ev[0].Item != "group ops/oncall" {
		t.Fatalf("group key event %+v", ev[0])
	}
	for _, n := range members {
		if w.prompts(n) != prompts[n] {
			t.Fatalf("%s's group key job prompted", n)
		}
	}
	for _, n := range []string{"alice", "carol"} {
		gs := w.groups(n, map[string]string{"keys": "1"})
		if len(gs) != 1 || gs[0].KeyReady == nil || !*gs[0].KeyReady {
			t.Fatalf("%s's team-groups after the key %+v", n, gs)
		}
	}
}

// TestAgentGroupMembersBatchCap: a member list over teamlog.MaxGroupBatch
// (adds and removes together) is a bad request, before any name is
// resolved and before any prompt (GroupMembers.Marshal would panic).
func TestAgentGroupMembersBatchCap(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.makeGroup()
	names := func(prefix string, n int) string {
		l := make([]string, n)
		for i := range l {
			l[i] = prefix + strconv.Itoa(i)
		}
		return strings.Join(l, ",")
	}
	before := w.prompts("alice")
	for _, args := range []map[string]string{
		{"add": names("m", teamlog.MaxGroupBatch+1)},
		{"add": names("a", 600), "remove": names("r", teamlog.MaxGroupBatch+1-600)},
		{"add": " , ,"},
	} {
		args["change"], args["scope"], args["group"] = "group-members", "ops", "oncall"
		if _, err := w.cl["alice"].Team("team-propose", args, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("group-members with %d bytes of names: %v", len(args["add"])+len(args["remove"]), err)
		}
	}
	if _, err := w.cl["alice"].Team("team-propose", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall",
		"add": names("m", teamlog.MaxGroupBatch)}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("group-members with %d unknown names: %v", teamlog.MaxGroupBatch, err)
	}
	if w.prompts("alice") != before {
		t.Fatal("a refused group-members prompted")
	}
}

// TestAgentGroupJobsLockMidJob: a lock while a group key job waits on the
// server ends it (the team secrets zero, no job audited); after the unlock
// the next tick makes the key.
func TestAgentGroupJobsLockMidJob(t *testing.T) {
	w := newTeamWorld(t)
	st := newStall()
	st.typ = proto.TypePutGroupWraps
	w.found()
	w.admit("carol", st.dial)
	w.admit("dave", nil)
	w.makeGroup("carol", "dave")
	e := w.env["carol"]
	ts := w.session("carol")
	st.arm()
	done := make(chan struct{})
	go func() {
		e.srv.teamGroupJobs(ts)
		close(done)
	}()
	select {
	case <-st.stalled:
	case <-done:
		t.Fatal("the group jobs ended before PutGroupWraps")
	case <-time.After(10 * time.Second):
		t.Fatal("no PutGroupWraps")
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if !ts.c.Keys().Zero() || !ts.c.Cache().Zero() {
		t.Fatal("team secrets not zero after the lock")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the group jobs did not return after the lock")
	}
	if n := len(w.groupKeyEvents("carol")); n != 0 {
		t.Fatalf("%d group key events from the interrupted job", n)
	}
	st.mu.Lock()
	st.armed = false
	st.mu.Unlock()
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	e.srv.teamTick(w.session("carol"))
	if len(w.groupKeyEvents("carol")) == 0 {
		t.Fatal("the next tick made no group key")
	}
	if gs := w.groups("carol", map[string]string{"keys": "1"}); len(gs) != 1 || gs[0].KeyReady == nil || !*gs[0].KeyReady {
		t.Fatalf("team-groups after the tick %+v", gs)
	}
}

// TestAgentGroupApproveDrift (PF3-3, #7): a group approval previewed, then
// the group changes before the real run: a member added (the count), and
// separately a completed re-key (its rekey and key hash, same count). The
// real run with the old digest is ErrConflict with no prompt; a fresh
// preview's digest approves. A requester outside the group is refused
// ("not in the group").
func TestAgentGroupApproveDrift(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	for _, n := range []string{"carol", "dave", "erin", "frank"} {
		w.admit(n, nil)
	}
	item := w.put("db", "hunter2")
	w.makeGroup("carol", "dave")
	w.groupJobsNow("carol", "dave")
	if _, err := w.cl["erin"].Team("team-request", map[string]string{"item": item, "duration": "1h", "group": "oncall"}, nil, nil); !errors.Is(err, ErrTeam) ||
		!strings.Contains(err.Error(), "not in the group") {
		t.Fatalf("a request for a group the requester is not in: %v", err)
	}
	var rq map[string]string
	w.do("carol", "team-request", map[string]string{"item": item, "duration": "1h", "group": "oncall"}, nil, &rq)
	w.sync("alice")
	args := map[string]string{"request": rq["request"], "duration": "1h"}
	stale := func(p PromptPreview, what string) {
		t.Helper()
		before := w.prompts("alice")
		a := maps.Clone(args)
		a["shown"] = p.Digest
		if _, err := w.cl["alice"].Team("team-approve", a, nil, nil); !errors.Is(err, ErrConflict) {
			t.Fatalf("approve after %s with the old digest: %v, want ErrConflict", what, err)
		}
		if w.prompts("alice") != before {
			t.Fatalf("approve after %s with the old digest prompted", what)
		}
	}
	p := w.preview("alice", "team-approve", args, nil)
	w.govern("alice", "bob", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": "erin"})
	w.groupJobsNow("carol", "dave", "erin")
	if q := w.preview("alice", "team-approve", args, nil); !slices.Contains(q.Details, "group members now: 3") {
		t.Fatalf("details after the add %q", q.Details)
	}
	stale(p, "a member was added")
	p = w.preview("alice", "team-approve", args, nil)
	// Same count, new key: erin out, frank in (a re-key), the key made.
	w.govern("alice", "bob", map[string]string{"change": "group-members", "scope": "ops", "group": "oncall", "add": "frank", "remove": "erin"})
	w.groupJobsNow("carol", "dave", "frank")
	q := w.preview("alice", "team-approve", args, nil)
	if !slices.Contains(q.Details, "group members now: 3") || !hasPrefix(q.Details, "group key: rekey 1, hash ") {
		t.Fatalf("details after the re-key %q", q.Details)
	}
	stale(p, "a re-key completed")
	w.shown("alice", "team-approve", args, nil, q, nil)
}

// TestTeamPreviewRequestRefused (PF3-9): team-request raises no prompt, so
// team-preview refuses it, with or without a group.
func TestTeamPreviewRequestRefused(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	for _, a := range []map[string]string{{"op": "team-request", "item": strings.Repeat("ab", 16), "duration": "1h", "group": "oncall"},
		{"op": "team-request", "item": strings.Repeat("ab", 16), "duration": "1h"}} {
		if _, err := w.cl["alice"].Team("team-preview", a, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("team-preview of team-request %v: %v", a, err)
		}
	}
}

// TestGroupErrorMappings: the group refusals are ErrTeam with a detail
// that names them (ErrGroupChanged says to retry), and the client's
// team-group-key refusal events are audited as KindTeamGroupKey.
func TestGroupErrorMappings(t *testing.T) {
	for err, detail := range map[error]string{
		fmt.Errorf("%w: the group is at rekey 2", client.ErrGroupChanged): "group changed, retry",
		fmt.Errorf("%w: ops has 1 admins", items.ErrGroupNoApprovers):     "too few admins outside the group",
		fmt.Errorf("%w: requester of group 01", items.ErrNotInGroup):      "not in the group",
		fmt.Errorf("%w: rekey 1", client.ErrGroupKeyPending):              "group key pending",
		fmt.Errorf("%w: you are a member", items.ErrApproverInGroup):      "approver in the group",
	} {
		r := teamFail(err)
		if !strings.HasPrefix(r.Err, ErrTeam.Error()+": "+detail+": ") {
			t.Fatalf("teamFail(%v) = %q, want detail %q", err, r.Err, detail)
		}
	}
	w := newTeamWorld(t)
	w.found()
	w.env["alice"].srv.teamAuditAsync(client.Event{Kind: "team-group-key", Decision: "refused", Detail: "team: group key job skipped: x"})
	var got []audit.Event
	for _, e := range w.eventsLocked("alice") {
		if e.Kind == audit.KindTeamGroupKey {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Decision != "refused" || !strings.Contains(got[0].Method, "group key job skipped") {
		t.Fatalf("team-group-key refusal events %+v", got)
	}
}

// corruptKeyDial serves the first GetGroupKey answer cut to one byte once
// armed (a malformed answer for that group only).
type corruptKeyDial struct {
	mu    sync.Mutex
	armed bool
}

func (d *corruptKeyDial) dial(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
	c, err := client.Dial(ctx, addr, sg, node, knock)
	if err != nil {
		return nil, err
	}
	return &corruptKeyConn{Conn: c, d: d}, nil
}

type corruptKeyConn struct {
	client.Conn
	d   *corruptKeyDial
	cut bool
}

func (c *corruptKeyConn) WriteFrame(typ uint16, b []byte) error {
	c.d.mu.Lock()
	if c.d.armed && typ == proto.TypeGetGroupKey {
		c.cut, c.d.armed = true, false
	}
	c.d.mu.Unlock()
	return c.Conn.WriteFrame(typ, b)
}

func (c *corruptKeyConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	if c.cut && err == nil && len(b) > 1 {
		c.cut, b = false, b[:1]
	}
	return typ, b, err
}

// TestAgentGroupsKeyChecks: team-groups keys=1 makes at most
// maxGroupKeyChecks GroupKey calls (a group past the cap says so on its
// line), and a key that cannot be read shows on its group's line only.
func TestAgentGroupsKeyChecks(t *testing.T) {
	cd := &corruptKeyDial{}
	w := newTeamWorld(t)
	w.dials["alice"] = cd.dial
	w.found()
	w.govern("alice", "bob", map[string]string{"change": "group-create", "scope": "ops", "group": "a", "id": testGroupID})
	w.govern("alice", "bob", map[string]string{"change": "group-create", "scope": "ops", "group": "b", "id": strings.Repeat("0b", 16)})
	cd.mu.Lock()
	cd.armed = true
	cd.mu.Unlock()
	gs := w.groups("alice", map[string]string{"keys": "1"})
	if len(gs) != 2 || gs[0].KeyReady != nil || !strings.Contains(gs[0].KeyError, "malformed") ||
		gs[1].KeyReady == nil || *gs[1].KeyReady || gs[1].KeyError != "" {
		t.Fatalf("team-groups with one bad key %+v", gs)
	}
	old := maxGroupKeyChecks
	maxGroupKeyChecks = 1
	defer func() { maxGroupKeyChecks = old }()
	gs = w.groups("alice", map[string]string{"keys": "1"})
	if len(gs) != 2 || gs[0].KeyReady == nil || gs[1].KeyReady != nil || !gs[1].KeyCapped ||
		gs[1].KeyError != "more than 1 groups listed; name a scope" || gs[0].KeyCapped {
		t.Fatalf("team-groups past the cap %+v", gs)
	}
}
