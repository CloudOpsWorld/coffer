package client

import (
	"errors"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/teamlog"
)

// ---- fixture: admins alice and bob (A and B), members m1-m3 in ops, the
// group oncall, and an item ----

var testGroup = [16]byte{0xa0, 1}

// groupTeam founds a team with scope ops, members m1, m2 and m3, the group
// oncall of ops holding members, and alice's standard item in ops.
func groupTeam(t *testing.T, members ...string) (*team, [16]byte) {
	t.Helper()
	tm := newTeam(t)
	tm.scope("ops")
	for _, n := range []string{"m1", "m2", "m3"} {
		tm.admit(n, "ops")
	}
	tm.govern("alice", "bob", teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
		return teamlog.GroupCreate{Header: h, GroupID: testGroup, Scope: "ops", Name: "oncall"}.Marshal()
	})
	if len(members) > 0 {
		tm.groupChange(true, members, nil)
	}
	return tm, tm.put(items.TierStandard, "s3cret")
}

// groupChange adds and removes group members (alice proposes, bob
// co-signs); with all, every client syncs after it, else only alice and
// bob.
func (tm *team) groupChange(all bool, add, remove []string) {
	tm.t.Helper()
	a, r := tm.kids(add...), tm.kids(remove...)
	build := func(h teamlog.Header) []byte {
		return teamlog.GroupMembers{Header: h, GroupID: testGroup, Add: a, Remove: r}.Marshal()
	}
	if all {
		tm.govern("alice", "bob", teamlog.KindGroupMembers, build)
		return
	}
	tm.governQuiet("alice", "bob", teamlog.KindGroupMembers, build)
}

// governQuiet is govern with only a and b synced after it.
func (tm *team) governQuiet(a, b string, kind teamlog.Kind, build func(h teamlog.Header) []byte) {
	tm.t.Helper()
	tm.sync(a)
	pc, err := tm.cl[a].Propose(ctx(tm.t), kind, build)
	if err != nil {
		tm.t.Fatalf("propose: %v", err)
	}
	tm.sync(b)
	ps, err := tm.cl[b].Pending(ctx(tm.t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		tm.t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl[b].CoSign(ctx(tm.t), ps[0]); err != nil {
		tm.t.Fatalf("co-sign %s: %v", ps[0].Desc, err)
	}
	tm.f.CoSign()
	tm.sync(a)
	tm.sync(b)
}

// joinOps adds alice, a team admin, to ops as a member (a group member
// must be one, P3-3).
func (tm *team) joinOps(name string) {
	tm.t.Helper()
	pub := tm.pubs[name]
	tm.govern("alice", "bob", teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: name, Scope: "ops"}.Marshal()
	})
}

// groupJobs runs name's group jobs (after a sync).
func (tm *team) groupJobs(name string) GroupJobResult {
	tm.t.Helper()
	tm.sync(name)
	r, err := tm.cl[name].GroupJobs(ctx(tm.t))
	if err != nil {
		tm.t.Fatalf("%s group jobs: %v", name, err)
	}
	return r
}

// groupAsk has member request item for the group.
func (tm *team) groupAsk(member string, item [16]byte) [16]byte {
	tm.t.Helper()
	tm.sync(member)
	rid, err := tm.cl[member].Request(ctx(tm.t), item, testGroup, time.Hour, "on call")
	if err != nil {
		tm.t.Fatalf("group request: %v", err)
	}
	return rid
}

// groupGrant has member request item for the group and alice approve it;
// it returns the grant id.
func (tm *team) groupGrant(member string, item [16]byte, uses uint32) [16]byte {
	tm.t.Helper()
	rid := tm.groupAsk(member, item)
	pr := tm.prepare("alice", rid)
	if pr.Group == nil || pr.GroupKey == nil || pr.Group.ID != testGroup {
		tm.t.Fatalf("prepared group request: group %v key %v", pr.Group, pr.GroupKey)
	}
	app := tm.approve("alice", pr, uses)
	if app.Group != testGroup || app.GroupRekey != pr.GroupKey.Rekey || app.GroupKeyHash != pr.GroupKey.Hash() {
		tm.t.Fatalf("approval: group %x rekey %d", app.Group, app.GroupRekey)
	}
	return app.GrantID
}

func has(ids [][16]byte, id [16]byte) bool { return slices.Contains(ids, id) }

// ---- tests ----

// TestGroupEndToEndClient: the group is created with m1 and m2; m1's
// GroupJobs makes its key; m1 requests for the group and alice approves;
// m2's Sync lists the grant and Use opens it, with no mail to m2.
func TestGroupEndToEndClient(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	r := tm.groupJobs("m1")
	if len(r.Keys) != 1 || r.Keys[0].Group != testGroup || r.Keys[0].Rekey != 0 || r.Keys[0].Wrapped != 2 || r.Keys[0].Rewrapped != 0 {
		t.Fatalf("m1's jobs: %+v", r)
	}
	k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup)
	if err != nil || k.Rekey != 0 || k.Generator != tm.kid("m1") {
		t.Fatalf("group key: %+v %v", k, err)
	}
	id := tm.groupGrant("m1", item, 0)
	if r := tm.sync("m1"); !has(r.Granted, id) {
		t.Fatalf("the requester's sync: %+v", r)
	}
	tm.use("m1", item, "s3cret")

	tp := tm.tap("m2")
	mailed := false
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeSync && typ == proto.Resp(proto.TypeSync) {
			if sr, err := proto.UnmarshalSyncResp(body); err == nil && len(sr.Mail) > 0 {
				mailed = true
			}
		}
		return typ, body
	})
	res := tm.sync("m2")
	if !has(res.Granted, id) {
		t.Fatalf("m2's sync: %+v", res)
	}
	if g, ok := tm.cl["m2"].Cache().Get(id); !ok || g.Group != testGroup {
		t.Fatalf("m2's cached grant: %+v", g)
	}
	tm.use("m2", item, "s3cret")
	if mailed {
		t.Fatal("m2 was mailed")
	}
	if tp.count(proto.TypeGroupGrants) == 0 || tp.count(proto.TypeGetGroupKey) != 1 {
		t.Fatalf("m2's frames: %d group grants, %d group keys", tp.count(proto.TypeGroupGrants), tp.count(proto.TypeGetGroupKey))
	}
	// The grant is cached with its parts: the next use is offline.
	d := tp.dialed()
	tm.use("m2", item, "s3cret")
	if tp.dialed() != d {
		t.Fatal("the second use went to the server")
	}
}

// TestGroupGrantsPaging: with pages of 2, m2 caches all 5 grants; a
// revoked one is removed only after a full pass, and a pass cut short (a
// refusal, a lock) removes nothing.
func TestGroupGrantsPaging(t *testing.T) {
	old := server.GroupGrantsPage
	server.GroupGrantsPage = 2
	t.Cleanup(func() { server.GroupGrantsPage = old })
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	var ids [][16]byte
	for range 5 {
		ids = append(ids, tm.groupGrant("m1", item, 0))
	}
	tp := tm.tap("m2")
	if r := tm.sync("m2"); len(r.Granted) != 5 || len(tm.cl["m2"].Cache().List()) != 5 {
		t.Fatalf("m2's sync: %+v", r)
	}
	if n := tp.count(proto.TypeGroupGrants); n != 3 {
		t.Fatalf("%d pages for 5 grants in pages of 2", n)
	}
	if err := tm.cl["alice"].Revoke(ctx(t), ids[0]); err != nil {
		t.Fatal(err)
	}

	// The second page refused: nothing is removed.
	pages := 0
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req != proto.TypeGroupGrants {
			return typ, body
		}
		if pages++; pages == 2 {
			return proto.TypeError, proto.Error{Code: proto.CodeUnavailable, Msg: "busy"}.Marshal()
		}
		return typ, body
	})
	if r := tm.sync("m2"); len(r.Removed) != 0 || len(tm.cl["m2"].Cache().List()) != 5 {
		t.Fatalf("a pass cut short removed %x", r.Removed)
	}
	tp.setEdit(nil)
	if r := tm.sync("m2"); !slices.Equal(r.Removed, ids[:1]) || len(tm.cl["m2"].Cache().List()) != 4 {
		t.Fatalf("a full pass removed %x", r.Removed)
	}

	// A lock during the pass: nothing is removed.
	if err := tm.cl["alice"].Revoke(ctx(t), ids[1]); err != nil {
		t.Fatal(err)
	}
	pages = 0
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGroupGrants {
			if pages++; pages == 2 {
				tm.cl["m2"].Wipe()
			}
		}
		return typ, body
	})
	r, err := tm.cl["m2"].Sync(ctx(t))
	if !errors.Is(err, ErrLocked) || len(r.Removed) != 0 || len(tm.cl["m2"].Cache().List()) != 4 {
		t.Fatalf("a pass cut short by a lock: removed %x, %v", r.Removed, err)
	}
}

// TestRemovedMemberDropsCache: m2 used the grant (parts cached); m2 is
// removed from the group; m2's next Sync removes the grant and wipes its
// parts.
func TestRemovedMemberDropsCache(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 0)
	tm.sync("m2")
	tm.use("m2", item, "s3cret")
	c := tm.cl["m2"]
	c.cfg.Cache.mu.Lock()
	a, w := c.cfg.Cache.m[id].A, c.cfg.Cache.m[id].SealedW
	c.cfg.Cache.mu.Unlock()
	if len(a) == 0 || allZero(a) {
		t.Fatal("m2's parts are not cached")
	}
	tm.groupChange(false, nil, []string{"m2"})
	r := tm.sync("m2")
	if !has(r.Removed, id) || has(r.Rerequest, id) {
		t.Fatalf("m2's sync after its removal: %+v", r)
	}
	if _, ok := c.Cache().Get(id); ok || !allZero(a) || !allZero(w) {
		t.Fatal("the grant or its parts were kept")
	}
	if _, err := c.Use(ctx(t), item); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("use after the removal: %v", err)
	}
}

// TestRerequestApproverJoined: alice, the approver, joins the group: the
// members' Sync lists the grant in Removed and in Rerequest (P3-6).
func TestRerequestApproverJoined(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 0)
	if r := tm.sync("m2"); !has(r.Granted, id) {
		t.Fatalf("m2's sync: %+v", r)
	}
	tm.joinOps("alice")
	tm.groupChange(false, []string{"alice"}, nil)
	r := tm.sync("m2")
	if !has(r.Removed, id) || !has(r.Rerequest, id) {
		t.Fatalf("m2's sync after the approver joined: %+v", r)
	}
	// The listing still names the grant: it is not taken again.
	if r := tm.sync("m2"); has(r.Granted, id) {
		t.Fatalf("m2 took the grant again: %+v", r)
	}
}

// TestApproveRefusedInGroup: alice joins the group; her PrepareApprove of
// a request for it is ErrApproverInGroup before any I/O.
func TestApproveRefusedInGroup(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.joinOps("alice")
	tm.groupChange(true, []string{"alice"}, nil)
	rid := tm.groupAsk("m1", item)
	tm.sync("alice")
	var rb []byte
	for _, b := range tm.cl["alice"].Inbox().Requests {
		if pr, err := tm.cl["alice"].DecodeRequest(b); err == nil && pr.Request.RequestID == rid {
			rb = b
		}
	}
	if rb == nil {
		t.Fatal("no request")
	}
	tp := tm.tap("alice")
	_, err := tm.cl["alice"].PrepareApprove(ctx(t), rb)
	if !errors.Is(err, items.ErrApproverInGroup) {
		t.Fatalf("prepare approve by a group member: %v", err)
	}
	if tp.dialed() != 0 {
		t.Fatalf("%d dials before the refusal", tp.dialed())
	}
	// bob, outside the group, may.
	pr := tm.prepare("bob", rid)
	if pr.GroupKey == nil {
		t.Fatal("bob's prepared request has no group key")
	}
}

// TestBuildApprovalGroupChecks: BuildApproval's group checks on the
// verified state (checkGroupApproval): a key or a pending grant at a stale
// re-key count is ErrGroupChanged, a pending grant of another group too,
// a requester outside the group is ErrNotInGroup at a first approval, and
// edit rights are refused (P3-7).
func TestBuildApprovalGroupChecks(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	k0, err := tm.cl["alice"].GroupKey(ctx(t), testGroup)
	if err != nil {
		t.Fatal(err)
	}
	tm.groupChange(true, nil, []string{"m3"})
	tm.groupJobs("m1")
	k1, err := tm.cl["alice"].GroupKey(ctx(t), testGroup)
	if err != nil || k1.Rekey != 1 {
		t.Fatalf("key after the re-key: %+v %v", k1, err)
	}
	c := tm.cl["alice"]
	st := c.State()
	def := items.ShareDef{K: 1}
	base := func() PendingRequest {
		return PendingRequest{Request: items.Request{Group: testGroup, Requester: tm.kid("m1")},
			Version: items.Version{Scope: "ops", Tier: items.TierStandard}, GroupKey: &k1}
	}
	for _, tc := range []struct {
		name   string
		edit   func(pr *PendingRequest)
		rights uint8
		want   error
	}{
		{"current", func(*PendingRequest) {}, items.RightsUse, nil},
		{"stale key", func(pr *PendingRequest) { pr.GroupKey = &k0 }, items.RightsUse, ErrGroupChanged},
		{"stale pending", func(pr *PendingRequest) {
			pr.Pending = &items.Grant{Group: testGroup, GroupRekey: 0, GroupKeyHash: k0.Hash()}
		}, items.RightsUse, ErrGroupChanged},
		{"pending of another group", func(pr *PendingRequest) {
			pr.Pending = &items.Grant{Group: [16]byte{7}, GroupRekey: 1, GroupKeyHash: k1.Hash()}
		}, items.RightsUse, ErrGroupChanged},
		{"pending at the key", func(pr *PendingRequest) {
			pr.Pending = &items.Grant{Group: testGroup, GroupRekey: 1, GroupKeyHash: k1.Hash()}
		}, items.RightsUse, nil},
		{"requester outside", func(pr *PendingRequest) { pr.Request.Requester = tm.kid("m3") }, items.RightsUse, items.ErrNotInGroup},
		{"edit rights", func(*PendingRequest) {}, items.RightsEdit, ErrNoGrant},
		{"no key", func(pr *PendingRequest) { pr.GroupKey = nil }, items.RightsUse, ErrRefused},
		{"key for a personal request", func(pr *PendingRequest) { pr.Request.Group = [16]byte{} }, items.RightsUse, ErrRefused},
	} {
		pr := base()
		tc.edit(&pr)
		err := c.checkGroupApproval(st, pr, def, tc.rights)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// TestJoinStalePendingRefused: checkGrantPending on its own refuses a
// pending group grant approved at an older re-key count than the prepared
// key (ErrGroupChanged): alice approves at rekey 0 (k = 2), m2 leaves the
// group (rekey 1) and m1 makes the new key; bob's check of the pending
// grant he saw at rekey 0 against the key at rekey 1 fails.
func TestJoinStalePendingRefused(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	for _, n := range []string{"m1", "m2"} {
		tm.admit(n, "ops")
	}
	tm.govern("alice", "bob", teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
		return teamlog.GroupCreate{Header: h, GroupID: testGroup, Scope: "ops", Name: "oncall"}.Marshal()
	})
	tm.groupChange(true, []string{"m1", "m2"}, nil)
	item := tm.put(items.TierStandard, "s3cret")
	tm.groupJobs("m1")
	rid := tm.groupAsk("m1", item)
	tm.approve("alice", tm.prepare("alice", rid), 0)

	tp := tm.tap("bob")
	var view []byte
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGrant && typ == proto.Resp(proto.TypeGetGrant) {
			view = slices.Clone(body)
		}
		return typ, body
	})
	pr := tm.prepare("bob", rid)
	if pr.Pending == nil || pr.GroupKey == nil || pr.GroupKey.Rekey != 0 || view == nil {
		t.Fatalf("bob's prepare at rekey 0: pending %v key %v", pr.Pending, pr.GroupKey)
	}
	gv, err := proto.UnmarshalGrantView(view)
	if err != nil {
		t.Fatal(err)
	}
	pr.Pending = nil
	if err := tm.cl["bob"].checkGrantPending(&pr, gv); err != nil || pr.Pending == nil {
		t.Fatalf("the pending grant at its own key: %v", err)
	}

	tm.groupChange(true, nil, []string{"m2"})
	tm.groupJobs("m1")
	k1, err := tm.cl["bob"].GroupKey(ctx(t), testGroup)
	if err != nil || k1.Rekey != 1 {
		t.Fatalf("key after the re-key: %+v %v", k1, err)
	}
	pr.Pending, pr.GroupKey = nil, &k1
	if err := tm.cl["bob"].checkGrantPending(&pr, gv); !errors.Is(err, ErrGroupChanged) {
		t.Fatalf("a pending grant at rekey 0 against the key at rekey 1: %v", err)
	}
}
