package client

// Tests added at the Task 8 review (Minors 1-9).

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// auditDetails is the details of the audited events of kind and decision.
func (tm *team) auditDetails(kind, decision string) []string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	var out []string
	for _, e := range tm.events {
		if e.Kind == kind && e.Decision == decision {
			out = append(out, e.Detail)
		}
	}
	return out
}

func anyContains(l []string, sub string) bool {
	for _, s := range l {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// setOpenWrap replaces openWrap for one test.
func setOpenWrap(t *testing.T, f func(groupkey.Key, groupkey.Wrap, *identity.Identity) (*groupkey.Private, error)) {
	openWrap = f
	t.Cleanup(func() { openWrap = groupkey.OpenWrap })
}

func mismatch(groupkey.Key, groupkey.Wrap, *identity.Identity) (*groupkey.Private, error) {
	return nil, groupkey.ErrKeyMismatch
}

// TestKeyJobInterruptedResumes (Minor 1): m1's re-key is cut short (its
// keys wiped) right after the key and its own wrap (sent alone, first),
// before any re-wrap. The server lists m1 (a fresh client) a wrap job for
// its own attempt, which resumes the re-wraps and wraps the key to m2;
// the key completes and m2 uses the grant.
func TestKeyJobInterruptedResumes(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	tm.groupGrant("m2", item, 0)
	tm.groupChange(true, nil, []string{"m3"})
	tm.sync("m1")
	tp := tm.tap("m1")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePutGroupWraps {
			tm.cl["m1"].Wipe()
		}
		return typ, body
	})
	if _, err := tm.cl["m1"].GroupJobs(ctx(t)); !errors.Is(err, ErrLocked) {
		t.Fatalf("the cut job: %v", err)
	}
	if tp.count(proto.TypePutGroupKey) != 1 || tp.count(proto.TypePutGroupWraps) != 1 || tp.count(proto.TypePutRewraps) != 0 {
		t.Fatalf("the cut job sent %d keys, %d wrap batches, %d re-wraps", tp.count(proto.TypePutGroupKey),
			tp.count(proto.TypePutGroupWraps), tp.count(proto.TypePutRewraps))
	}
	if _, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); !errors.Is(err, ErrGroupKeyPending) {
		t.Fatalf("the key completed: %v", err)
	}
	tp.setEdit(nil)
	tm.client("m1")
	r := tm.groupJobs("m1")
	if len(r.Wraps) != 1 || r.Wraps[0].Rekey != 1 || r.Wraps[0].Wrapped != 1 || r.Wraps[0].Rewrapped != 1 {
		t.Fatalf("the resumed job: %+v (%q)", r, tm.auditDetails("team-group-key", "refused"))
	}
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 {
		t.Fatalf("the key after the resume: %+v %v", k, err)
	}
	tm.sync("m2")
	tm.use("m2", item, "s3cret")
}

// TestOwnWrapFailsNothingPosted (Minor 6): a new key whose own wrap does
// not open is refused before anything is sent.
func TestOwnWrapFailsNothingPosted(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	setOpenWrap(t, mismatch)
	tp := tm.tap("m1")
	if r := tm.groupJobs("m1"); len(r.Keys) != 0 {
		t.Fatalf("a key whose own wrap does not open: %+v", r)
	}
	for _, typ := range []uint16{proto.TypePutGroupKey, proto.TypePutGroupWraps, proto.TypePutRewraps} {
		if n := tp.count(typ); n != 0 {
			t.Fatalf("%d frames of type %d", n, typ)
		}
	}
	if !anyContains(tm.auditDetails("team-group-key", "refused"), "its own wrap does not open") {
		t.Fatal("the refusal was not audited")
	}
}

// TestJobWrapErrNaming (Minor 6): a From wrap (key job) and a current
// wrap (wrap job) that do not open name the wrapper and the generator.
func TestJobWrapErrNaming(t *testing.T) {
	const naming = `does not open; it was made by "m1", the key by "m1"`
	t.Run("key job", func(t *testing.T) {
		tm, item := groupTeam(t, "m1", "m2", "m3")
		tm.groupJobs("m1")
		tm.groupGrant("m2", item, 0)
		tm.groupChange(true, nil, []string{"m3"})
		setOpenWrap(t, func(k groupkey.Key, w groupkey.Wrap, id *identity.Identity) (*groupkey.Private, error) {
			if k.Rekey == 0 {
				return nil, groupkey.ErrKeyMismatch
			}
			return groupkey.OpenWrap(k, w, id)
		})
		if r := tm.groupJobs("m1"); len(r.Keys) != 0 {
			t.Fatalf("a key job whose From wrap does not open: %+v", r)
		}
		if !anyContains(tm.auditDetails("team-group-key", "refused"), naming) {
			t.Fatalf("no naming: %q", tm.auditDetails("team-group-key", "refused"))
		}
	})
	t.Run("wrap job", func(t *testing.T) {
		tm, _ := groupTeam(t, "m1", "m2")
		tm.groupJobs("m1")
		tm.groupChange(true, []string{"m3"}, nil)
		setOpenWrap(t, mismatch)
		if r := tm.groupJobs("m1"); len(r.Wraps) != 0 {
			t.Fatalf("a wrap job whose wrap does not open: %+v", r)
		}
		if !anyContains(tm.auditDetails("team-group-key", "refused"), naming) {
			t.Fatalf("no naming: %q", tm.auditDetails("team-group-key", "refused"))
		}
	})
}

// TestUseKeyHashMismatch (Minor 6): a valid key at the grant's rekey made
// by a current member (m2's own attempt), but not the one the approvals
// name, is refused before W is fetched.
func TestUseKeyHashMismatch(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.groupGrant("m2", item, 0)
	tm.sync("m2")
	st := tm.cl["m2"].State()
	m2 := tm.ids["m2"]
	sk, p, err := groupkey.New(st, testGroup, m2, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Wipe()
	sw, err := groupkey.NewWrap(p, m2, m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	tp := tm.tap("m2")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGroupKey && typ == proto.Resp(proto.TypeGetGroupKey) {
			return typ, proto.GroupKeyView{Key: sk.Marshal(), Complete: true, Wrap: sw.Marshal()}.Marshal()
		}
		return typ, body
	})
	_, err = tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "not the one the grant names") {
		t.Fatalf("use with another valid key of the rekey: %v", err)
	}
	if tp.count(proto.TypeFetchW) != 0 {
		t.Fatal("W fetched")
	}
}

// TestRewrapCandidatesExclusions (Minor 6): a key job re-wraps neither a
// grant one of whose approvers joined the group (alice) nor one not
// openable at From (its re-wraps hidden).
func TestRewrapCandidatesExclusions(t *testing.T) {
	t.Run("approver in the group", func(t *testing.T) {
		tm, item := groupTeam(t, "m1", "m2", "m3")
		tm.groupJobs("m1")
		tm.groupGrant("m2", item, 0)
		tm.joinOps("alice")
		tm.groupChange(true, []string{"alice"}, []string{"m3"})
		tp := tm.tap("m1")
		r := tm.groupJobs("m1")
		if len(r.Keys) != 1 || r.Keys[0].Rewrapped != 0 || tp.count(proto.TypePutRewraps) != 0 {
			t.Fatalf("re-key with an approver in the group: %+v", r)
		}
	})
	t.Run("not openable at From", func(t *testing.T) {
		tm, item := groupTeam(t, "m1", "m2", "m3")
		tm.groupJobs("m1")
		tm.groupGrant("m2", item, 0)
		tm.groupChange(true, nil, []string{"m3"})
		if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rewrapped != 1 {
			t.Fatalf("re-key to 1: %+v", r)
		}
		tm.groupChange(true, nil, []string{"m2"})
		tp := tm.tap("m1")
		tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
			if req == proto.TypeGetGrant && typ == proto.Resp(proto.TypeGetGrant) {
				if v, err := proto.UnmarshalGrantView(body); err == nil {
					v.Rewraps, v.RewrapRekey = nil, 0
					return typ, v.Marshal()
				}
			}
			return typ, body
		})
		r := tm.groupJobs("m1")
		if len(r.Keys) != 1 || r.Keys[0].Rekey != 2 || r.Keys[0].Rewrapped != 0 || tp.count(proto.TypePutRewraps) != 0 {
			t.Fatalf("re-key to 2 with the grant not openable at 1: %+v", r)
		}
	})
}

// regroup returns the signed approval b with its group set to group (the
// signature no longer holds: these checks come before it is verified).
func regroup(t *testing.T, b []byte, group [16]byte) []byte {
	t.Helper()
	app, sa, err := decodeApproval(b)
	if err != nil {
		t.Fatal(err)
	}
	app.Group = group
	sa.Body = app.Marshal()
	return sa.Marshal()
}

// TestGroupMismatchChecks (Minor 6): approvals of two groups in one view
// (grantOfView), a cached grant whose Group is not its approvals'
// (validGrant), and a pending grant of another group than the request's
// (PrepareJoin, checkGrantPending) are refused.
func TestGroupMismatchChecks(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	id := tm.groupGrant("m2", item, 0)
	tm.sync("m2")
	c := tm.cl["m2"]
	view, err := c.GetGrant(ctx(t), id)
	if err != nil {
		t.Fatal(err)
	}
	versions := map[[24]byte][]byte{}
	if _, ok := grantOfView(view, tm.kid("m2"), versions); !ok {
		t.Fatal("the group grant's own view refused")
	}
	mixed := view
	mixed.Approvals = []proto.Reasoned{view.Approvals[0], view.Approvals[0]}
	mixed.Approvals[1].Signed = regroup(t, view.Approvals[0].Signed, [16]byte{0xa0, 9})
	if _, ok := grantOfView(mixed, tm.kid("m2"), versions); ok {
		t.Fatal("approvals of two groups made one grant")
	}
	g, ok := c.cfg.Cache.Get(id)
	if !ok {
		t.Fatal("not cached")
	}
	g.Group = [16]byte{0xa0, 9}
	if _, _, err := c.validGrant(c.State(), g, c.Now()); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("a cached grant of another group than its approvals': %v", err)
	}
}

// TestPendingGroupMismatch (Minor 6) and TestPendingGrantsGroupFilter
// (Minor 8) share a k = 2 team: alice approves m1's request for the group
// at rekey 0, which leaves a pending grant.
func pendingGroupTeam(t *testing.T) (*team, [16]byte) {
	t.Helper()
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
	return tm, rid
}

func TestPendingGroupMismatch(t *testing.T) {
	tm, rid := pendingGroupTeam(t)
	pr := tm.prepare("bob", rid)
	if pr.Pending == nil {
		t.Fatal("no pending grant")
	}
	// checkGrantPending: the request names another group.
	view, err := tm.cl["bob"].GetGrant(ctx(t), pr.Pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	other := pr
	other.Pending, other.Request.Group = nil, [16]byte{0xa0, 9}
	if err := tm.cl["bob"].checkGrantPending(&other, view); !errors.Is(err, ErrRefused) {
		t.Fatalf("a pending grant of another group than the request's: %v", err)
	}
	// PrepareJoin: the served pending grant's approval names another group.
	tp := tm.tap("bob")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGrant && typ == proto.Resp(proto.TypeGetGrant) {
			if v, err := proto.UnmarshalGrantView(body); err == nil && len(v.Approvals) > 0 {
				v.Approvals[0].Signed = regroup(t, v.Approvals[0].Signed, [16]byte{0xa0, 9})
				return typ, v.Marshal()
			}
		}
		return typ, body
	})
	if _, err := tm.cl["bob"].PrepareJoin(ctx(t), rid); !errors.Is(err, ErrRefused) {
		t.Fatalf("PrepareJoin of a pending grant of another group: %v", err)
	}
}

func TestPendingGrantsGroupFilter(t *testing.T) {
	tm, _ := pendingGroupTeam(t)
	count := func(admin string) int {
		t.Helper()
		tm.sync(admin)
		l, err := tm.cl[admin].PendingGrants(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	if n := count("bob"); n != 1 {
		t.Fatalf("bob's pending grants: %d", n)
	}
	// dave joins the group: PrepareJoin would refuse him.
	tm.groupChange(true, []string{"dave"}, nil)
	if n := count("dave"); n != 0 {
		t.Fatalf("an admin in the group lists %d pending grants", n)
	}
	if n := count("bob"); n != 1 {
		t.Fatalf("bob's pending grants after dave joined: %d", n)
	}
	// m2 leaves: the pending grant is at a stale rekey. The server drops
	// it; a server that still serves it (replayed here) is not believed.
	tp := tm.tap("bob")
	saved := map[uint16][]byte{}
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePendingGrants || req == proto.TypeGetGrant {
			saved[req] = slices.Clone(body)
		}
		return typ, body
	})
	if n := count("bob"); n != 1 || len(saved) != 2 {
		t.Fatalf("bob's pending grants, recorded: %d", n)
	}
	tm.groupChange(true, nil, []string{"m2"})
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if b, ok := saved[req]; ok {
			return proto.Resp(req), b
		}
		return typ, body
	})
	if n := count("bob"); n != 0 {
		t.Fatalf("a stale pending grant listed: %d", n)
	}
}

// TestGroupPassMaxMail (Minor 6): one Sync takes at most groupPassMax new
// group grants; the next takes the rest.
func TestGroupPassMaxMail(t *testing.T) {
	old := groupPassMax
	groupPassMax = 2
	t.Cleanup(func() { groupPassMax = old })
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	for range 3 {
		tm.groupGrant("m1", item, 0)
	}
	if r := tm.sync("m2"); len(r.Granted) != 2 {
		t.Fatalf("first sync: %d granted", len(r.Granted))
	}
	if r := tm.sync("m2"); len(r.Granted) != 1 {
		t.Fatalf("second sync: %d granted", len(r.Granted))
	}
}

// TestGroupDeletedRemoved (Minor 6): deleting the group removes its
// grants from a member's cache at its next sync.
func TestGroupDeletedRemoved(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 0)
	if r := tm.sync("m2"); !has(r.Granted, id) {
		t.Fatalf("m2's sync: %+v", r)
	}
	tm.governQuiet("alice", "bob", teamlog.KindGroupDelete, func(h teamlog.Header) []byte {
		return teamlog.GroupDelete{Header: h, GroupID: testGroup}.Marshal()
	})
	if r := tm.sync("m2"); !has(r.Removed, id) || has(tm.idsOf("m2"), id) {
		t.Fatalf("m2's sync after the deletion: %+v", r)
	}
}

// TestServerErrGroupCodes (Minor 6): the two group codes map to their
// errors.
func TestServerErrGroupCodes(t *testing.T) {
	if err := serverErr(&proto.Error{Code: proto.CodeGroupKeyPending, Msg: "x"}); !errors.Is(err, ErrGroupKeyPending) {
		t.Errorf("CodeGroupKeyPending: %v", err)
	}
	if err := serverErr(&proto.Error{Code: proto.CodeGroupChanged, Msg: "x"}); !errors.Is(err, ErrGroupChanged) {
		t.Errorf("CodeGroupChanged: %v", err)
	}
}
