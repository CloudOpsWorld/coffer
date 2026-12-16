package client

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/proto"
)

// lagRekey sets up m2 with a lagging state: m4 joins the group in an
// add-only entry (no re-key) and m1 wraps the rekey-0 key to it; then m3
// is removed (rekey 1). Only alice, bob, m1 and m4 sync those entries;
// m2 holds the group grant id (synced before both).
func lagRekey(t *testing.T) (*team, [16]byte, [16]byte) {
	t.Helper()
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.admit("m4", "ops")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 2) // limited: m2 caches no parts
	if tm.sync("m2"); !has(tm.idsOf("m2"), id) {
		t.Fatal("m2 does not hold the grant")
	}
	tm.groupChange(false, []string{"m4"}, nil)
	if r := tm.groupJobs("m1"); len(r.Wraps) != 1 {
		t.Fatalf("m1's wrap to m4: %+v", r)
	}
	tm.groupChange(false, nil, []string{"m3"})
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 0 || g.Members[tm.kid("m4")] {
		t.Fatalf("m2's state does not lag: %+v", g)
	}
	return tm, item, id
}

// TestUseLaggingStateRefreshes (follow-up D2): m4, a member m2's state
// does not have, makes the rekey-1 key and re-wraps the grant. m2's Use
// sees a key above its state's re-key count by someone not in the group:
// it refreshes its state once and opens the grant, as the approve path
// does.
func TestUseLaggingStateRefreshes(t *testing.T) {
	tm, item, _ := lagRekey(t)
	if r := tm.groupJobs("m4"); len(r.Keys) != 1 || r.Keys[0].Rekey != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m4's re-key: %+v (%q)", r, tm.auditDetails("team-group-key", "refused"))
	}
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 0 {
		t.Fatalf("m2's state moved: rekey %d", g.Rekey)
	}
	o, err := tm.cl["m2"].Use(ctx(t), item)
	if err != nil || string(o.Secret) != "s3cret" {
		t.Fatalf("a use on a lagging state: %+v %v", o, err)
	}
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 1 {
		t.Fatalf("m2's state after the use: rekey %d", g.Rekey)
	}
}

// TestGroupJobsLaggingStateRefreshes (follow-up D2): m2's state lags
// (rekey 0, without m4) when its GroupJobs runs. The server lists a key
// job at rekey 1: GroupJobs refreshes the state once instead of
// refusing, then makes the key and re-wraps the grant from rekey 0; no
// refusal is audited.
func TestGroupJobsLaggingStateRefreshes(t *testing.T) {
	tm, item, _ := lagRekey(t)
	r, err := tm.cl["m2"].GroupJobs(ctx(t)) // no sync first
	if err != nil || len(r.Keys) != 1 || r.Keys[0].Rekey != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m2's jobs on a lagging state: %+v %v (%q)", r, err, tm.auditDetails("team-group-key", "refused"))
	}
	if d := tm.auditDetails("team-group-key", "refused"); len(d) != 0 {
		t.Fatalf("a lag was audited as a refusal: %q", d)
	}
	tm.sync("m4")
	tm.use("m4", item, "s3cret")
}

// TestGroupJobsLaggingWrapJob (follow-up D2): a wrap job naming a
// newcomer m2's state does not have refreshes the state once and is done.
func TestGroupJobsLaggingWrapJob(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.sync("m2")
	tm.groupChange(false, []string{"m3"}, nil) // m2 does not sync
	r, err := tm.cl["m2"].GroupJobs(ctx(t))
	if err != nil || len(r.Wraps) != 1 || r.Wraps[0].Wrapped != 1 {
		t.Fatalf("m2's wrap job on a lagging state: %+v %v (%q)", r, err, tm.auditDetails("team-group-key", "refused"))
	}
	if !tm.cl["m2"].State().InGroup(testGroup, tm.kid("m3")) {
		t.Fatal("m2's state was not refreshed")
	}
}

// TestLagRefreshFailsKeepsBoth (follow-up D1): when the refresh after a
// lag refusal fails, the error keeps the refusal and notes the refresh's
// failure: both match.
func TestLagRefreshFailsKeepsBoth(t *testing.T) {
	tm, _, _ := lagRekey(t)
	if r := tm.groupJobs("m4"); len(r.Keys) != 1 {
		t.Fatalf("m4's re-key: %+v", r)
	}
	tp := tm.tap("m2")
	refusal := proto.Error{Code: proto.CodeRefused, Msg: "log unavailable"}.Marshal()
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetLog || req == proto.TypeGetHead {
			return proto.TypeError, refusal
		}
		return typ, body
	})
	_, err := tm.cl["m2"].GroupKey(ctx(t), testGroup)
	if !errors.Is(err, ErrGroupChanged) || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "log unavailable") {
		t.Fatalf("GroupKey with a failed refresh: %v", err)
	}
}

// TestNamesInMarks (follow-up B3): the blame names of a wrap or re-wrap
// that does not open come from namesIn, whose callers pass only signers a
// groupkey or items check verified on st, or checkHistSig against the key
// history. namesIn itself still marks an id it cannot place (in neither)
// "(unverified)", and leaves a member of st unmarked.
func TestNamesInMarks(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	c := tm.cl["m2"]
	stranger := [32]byte{0xee, 1}
	got := c.namesIn(c.State(), [][32]byte{tm.kid("m1"), stranger})
	if !strings.Contains(got, `"m1"`) || strings.Contains(got, `"m1" (unverified)`) || !strings.Contains(got, " (unverified)") {
		t.Fatalf("namesIn: %s", got)
	}
}

// TestUseLaggingRemovalRekey (follow-up D2, the common case): m3 is
// removed and m1, still in m2's state, re-keys and re-wraps the grant;
// m2's state lags at rekey 0. Its Use sees a key above its state's re-key
// count (groupkey ErrStale): it refreshes once and opens the grant.
func TestUseLaggingRemovalRekey(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 2)
	if tm.sync("m2"); !has(tm.idsOf("m2"), id) {
		t.Fatal("m2 does not hold the grant")
	}
	tm.groupChange(false, nil, []string{"m3"})
	if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m1's re-key: %+v", r)
	}
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 0 {
		t.Fatalf("m2's state does not lag: rekey %d", g.Rekey)
	}
	o, err := tm.cl["m2"].Use(ctx(t), item)
	if err != nil || string(o.Secret) != "s3cret" {
		t.Fatalf("a use on a lagging state after a removal: %+v %v", o, err)
	}
}
