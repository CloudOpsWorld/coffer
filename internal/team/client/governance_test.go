package client

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// groupAddTeam (P3-20, PF3-1): ops with 4 admins (alice, bob, and carol,
// dave as scope admins), sensitive k = 3, and the group "oncall" in ops.
func groupAddTeam(t *testing.T) (*team, [16]byte) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	tm.admit("dave", "ops")
	for _, n := range []string{"carol", "dave"} {
		key := tm.kid(n)
		tm.govern("alice", "bob", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
			return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: key}.Marshal()
		})
	}
	tm.govern("alice", "bob", teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: "ops", Tier: teamlog.TierSensitive, K: 3, Ceiling: 3600, ReasonRequired: true}.Marshal()
	})
	g := [16]byte{0xa0, 1}
	tm.govern("alice", "bob", teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
		return teamlog.GroupCreate{Header: h, GroupID: g, Scope: "ops", Name: "oncall"}.Marshal()
	})
	return tm, g
}

// pendingOne is name's one pending change, after a sync.
func (tm *team) pendingOne(name string) PendingChange {
	tm.t.Helper()
	tm.sync(name)
	ps, err := tm.cl[name].Pending(ctx(tm.t))
	if err != nil || len(ps) != 1 {
		tm.t.Fatalf("%s pending: %+v %v", name, ps, err)
	}
	return ps[0]
}

func (tm *team) kids(names ...string) [][32]byte {
	var out [][32]byte
	for _, n := range names {
		out = append(out, tm.kid(n))
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// TestCoSignPartial (PF3-1): Pending reports the signers so far and the
// count needed, read from the verified state; a server that claims
// another count is not believed; a co-sign short of the count is
// pending, and the last one applies the entry.
func TestCoSignPartial(t *testing.T) {
	tm, g := groupAddTeam(t)
	add := func(who string) {
		key := tm.kid(who)
		tm.sync("alice")
		if _, err := tm.cl["alice"].Propose(ctx(t), teamlog.KindGroupMembers, func(h teamlog.Header) []byte {
			return teamlog.GroupMembers{Header: h, GroupID: g, Add: [][32]byte{key}}.Marshal()
		}); err != nil {
			t.Fatalf("propose: %v", err)
		}
	}

	// 1. A server that claims another count (4: the Have check passes,
	// only Need is wrong) is not believed.
	add("carol")
	pc := tm.pendingOne("bob")
	if pc.Need != 3 || !slices.Equal(pc.Signers, tm.kids("alice")) {
		t.Fatalf("bob's pending: need %d, signers %x", pc.Need, pc.Signers)
	}
	tp := tm.tap("bob")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeCoSignEntry && typ == proto.Resp(proto.TypeCoSignEntry) {
			return typ, proto.CoSignResult{Have: 2, Need: 4}.Marshal()
		}
		return typ, body
	})
	if _, err := tm.cl["bob"].CoSign(ctx(t), pc); !errors.Is(err, ErrRefused) {
		t.Fatalf("a lying count: %v", err)
	}
	tp.setEdit(nil)
	// The server holds bob's signature; the count is the verified state's.
	pc = tm.pendingOne("dave")
	if pc.Need != 3 || !slices.Equal(pc.Signers, tm.kids("alice", "bob")) {
		t.Fatalf("dave's pending: need %d, signers %x", pc.Need, pc.Signers)
	}
	// An admin who signed already may not sign again.
	if err := tm.cl["bob"].CheckCoSign(tm.pendingOne("bob")); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("bob again: %v", err)
	}
	r, err := tm.cl["dave"].CoSign(ctx(t), pc)
	if err != nil || r.Index == 0 || r.Have != 3 || r.Need != 3 {
		t.Fatalf("dave's co-sign: %+v %v", r, err)
	}
	tm.f.CoSign()
	tm.syncAll()
	if !tm.cl["alice"].State().InGroup(g, tm.kid("carol")) {
		t.Fatal("carol not added")
	}

	// 2. A second admin's co-sign is pending, a third's applies it.
	add("dave")
	pc = tm.pendingOne("bob")
	r, err = tm.cl["bob"].CoSign(ctx(t), pc)
	if err != nil || r != (proto.CoSignResult{Have: 2, Need: 3}) {
		t.Fatalf("bob's co-sign: %+v %v", r, err)
	}
	pc = tm.pendingOne("carol")
	if err := tm.cl["carol"].CheckCoSign(pc); err != nil {
		t.Fatalf("carol may co-sign: %v", err)
	}
	r, err = tm.cl["carol"].CoSign(ctx(t), pc)
	if err != nil || r.Index == 0 || r.Have != 3 || r.Need != 3 {
		t.Fatalf("carol's co-sign: %+v %v", r, err)
	}
	tm.f.CoSign()
	tm.syncAll()
	if !tm.cl["alice"].State().InGroup(g, tm.kid("dave")) {
		t.Fatal("dave not added")
	}
}

// TestDescribeGroups (PF3-3): the pinned Describe texts of the three group
// kinds, a bounded list of 1024 adds, and DescribeFields lines exactly,
// identical over two runs.
func TestDescribeGroups(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	c := tm.cl["alice"]
	st := c.State().Clone()
	g, fresh := [16]byte{0xa0, 7}, [16]byte{0xa0, 8}
	keys := map[string][32]byte{}
	fps := map[string]string{}
	for _, n := range []string{"Ann", "Bob", "Carl"} {
		id, err := identity.New(tm.teamID)
		if err != nil {
			t.Fatal(err)
		}
		p := id.Public()
		keys[n], fps[n] = wire.KeyID(p.Sign), identity.Fingerprint(tm.teamID, p)
		st.Members[keys[n]] = teamlog.Member{Public: p, Name: n, Scopes: []string{"ops"}}
	}
	st.Groups[g] = teamlog.Group{ID: g, Scope: "ops", Name: "oncall", Members: map[[32]byte]bool{keys["Carl"]: true}}
	h := teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: tm.kid("alice")}
	entry := func(k teamlog.Kind, body []byte) teamlog.Entry { return teamlog.Entry{Kind: k, Body: body} }
	add := sortedIDs(keys["Ann"], keys["Bob"])
	create := entry(teamlog.KindGroupCreate, teamlog.GroupCreate{Header: h, GroupID: fresh, Scope: "ops", Name: "oncall"}.Marshal())
	members := entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g, Add: add, Remove: [][32]byte{keys["Carl"]}}.Marshal())
	del := entry(teamlog.KindGroupDelete, teamlog.GroupDelete{Header: h, GroupID: g}.Marshal())
	unknown := entry(teamlog.KindGroupDelete, teamlog.GroupDelete{Header: h, GroupID: fresh}.Marshal())

	for e, want := range map[*teamlog.Entry]string{
		&create:  `create group "oncall" in scope "ops"`,
		&members: `group ops/oncall: add "Ann", "Bob"; remove "Carl" (re-keys the group)`,
		&del:     `delete group ops/oncall (its grants stop)`,
	} {
		if got := c.Describe(st, *e); got != want {
			t.Errorf("Describe = %q, want %q", got, want)
		}
	}
	var many [][32]byte
	for i := range 1024 {
		many = append(many, [32]byte{0xee, byte(i >> 8), byte(i)})
	}
	// Neither adds nor removes: a sentence, not a trailing ": ".
	if got := c.Describe(st, entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g}.Marshal())); got != "group ops/oncall: no member added or removed" {
		t.Errorf("empty membership change: %q", got)
	}
	big := c.Describe(st, entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g, Add: many}.Marshal()))
	if !strings.HasPrefix(big, "group ops/oncall: add ") || !strings.HasSuffix(big, ", +1016 more") || strings.Count(big, "key ") != 8 ||
		strings.Contains(big, "re-keys") {
		t.Errorf("1024 adds: %q", big)
	}

	hexID := func(id [16]byte) string { return fmt.Sprintf("group id: %x", id[:]) }
	byKey := func(role, what string, ns ...string) []string {
		slices.SortFunc(ns, func(a, b string) int { ka, kb := keys[a], keys[b]; return bytes.Compare(ka[:], kb[:]) })
		var out []string
		for _, n := range ns {
			if what == "fingerprint" {
				out = append(out, role+" member fingerprint: "+fps[n])
			} else {
				out = append(out, fmt.Sprintf("%s member name: %q", role, n))
			}
		}
		return out
	}
	wantMembers := []string{"change: group membership", `scope: "ops"`, hexID(g), "signatures needed: 2", "effect: re-keys the group"}
	wantMembers = append(wantMembers, byKey("add", "fingerprint", "Ann", "Bob")...)
	wantMembers = append(wantMembers, "remove member fingerprint: "+fps["Carl"], `group name: "oncall"`)
	wantMembers = append(wantMembers, byKey("add", "name", "Ann", "Bob")...)
	wantMembers = append(wantMembers, `remove member name: "Carl"`)
	addOnly := entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g, Add: add}.Marshal())
	wantAdd := []string{"change: group membership", `scope: "ops"`, hexID(g), "signatures needed: 2"}
	wantAdd = append(append(append(wantAdd, byKey("add", "fingerprint", "Ann", "Bob")...), `group name: "oncall"`), byKey("add", "name", "Ann", "Bob")...)
	for _, tc := range []struct {
		name string
		st   *teamlog.State
		e    teamlog.Entry
		want []string
	}{
		{"create", st, create, []string{"change: create a group", `scope: "ops"`, hexID(fresh), `group name: "oncall"`}},
		{"delete", st, del, []string{"change: delete a group", `scope: "ops"`, hexID(g), `group name: "oncall"`,
			"effect: every grant of the group stops at once"}},
		{"delete unknown", st, unknown, []string{"change: delete a group", hexID(fresh) + " (not a group known here)",
			"effect: every grant of the group stops at once"}},
		{"members", st, members, wantMembers},
		{"add only", st, addOnly, wantAdd},
		// Removing a key not in the group: the verified state refuses it
		// (teamlog.SigsNeeded errs), and the line says so.
		{"refused", st, entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g, Remove: [][32]byte{keys["Ann"]}}.Marshal()),
			[]string{"change: group membership", `scope: "ops"`, hexID(g), "signatures needed: (none: the verified state refuses this change)",
				"effect: re-keys the group", "remove member fingerprint: " + fps["Ann"], `group name: "oncall"`, `remove member name: "Ann"`}},
		{"no state", nil, entry(teamlog.KindGroupMembers, teamlog.GroupMembers{Header: h, GroupID: g, Remove: [][32]byte{keys["Carl"]}}.Marshal()),
			[]string{"change: group membership", hexID(g) + " (not a group known here)", "signatures needed: (not checked: no verified state)",
				"effect: re-keys the group", fmt.Sprintf("remove member key id: %x (not a member known here)", keys["Carl"])}},
	} {
		got := c.DescribeFields(tc.st, tc.e)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: DescribeFields =\n%q\nwant\n%q", tc.name, got, tc.want)
		}
		if again := c.DescribeFields(tc.st, tc.e); !slices.Equal(again, got) {
			t.Errorf("%s: two runs differ", tc.name)
		}
	}
}
