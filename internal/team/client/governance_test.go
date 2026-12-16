package client

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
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
