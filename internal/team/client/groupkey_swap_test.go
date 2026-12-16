package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// swappedKey is a group key record for group at rekey with a fresh X-Wing
// public key, naming the signer of sign as its generator and signed by it.
func swappedKey(t *testing.T, teamID, group [16]byte, rekey uint32, sign ed25519.PrivateKey) []byte {
	t.Helper()
	kp, err := identity.New(teamID) // only for a valid 1216-byte X-Wing public key
	if err != nil {
		t.Fatal(err)
	}
	defer kp.Wipe()
	k := groupkey.Key{TeamID: teamID, GroupID: group, Rekey: rekey, Class: groupkey.ClassMember, Public: kp.Public().Enc,
		Generator: wire.KeyID(sign.Public().(ed25519.PublicKey))}
	return wire.Sign(sign, groupkey.DomainKey, k.Marshal()).Marshal()
}

// wearing is a key record for group at rekey naming id as its generator
// and signer, signed by sign (not id's key).
func wearing(t *testing.T, teamID, group [16]byte, rekey uint32, sign ed25519.PrivateKey, id [32]byte) []byte {
	t.Helper()
	kp, err := identity.New(teamID)
	if err != nil {
		t.Fatal(err)
	}
	defer kp.Wipe()
	k := groupkey.Key{TeamID: teamID, GroupID: group, Rekey: rekey, Class: groupkey.ClassMember, Public: kp.Public().Enc, Generator: id}
	s := wire.Sign(sign, groupkey.DomainKey, k.Marshal())
	s.Signer = id
	return s.Marshal()
}

// TestServerSwapsGroupKey (P3-4): the group is at rekey 1 (m3 removed,
// m1's key complete) and m2 asks for a group grant. The server answers
// the approver's key fetch with a key record of its own (signed by a key
// that is no member's), with one signed by the removed m3 at the current
// rekey (both refused as the server's: ErrRefused), with one of its own at
// the older rekey 0 (ErrRefused: never a team member), and with m1's
// genuine but superseded rekey-0 key marked complete (ErrGroupKeyPending). Each
// time client.GroupKey returns no key, PrepareApprove fails, Approve on
// what it returned is refused, and no approval is posted. With the
// server's honest answer the same request is approved and m2 opens it.
func TestServerSwapsGroupKey(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")

	// The rekey-0 record, as the server served it to alice.
	tp := tm.tap("alice")
	var stale []byte
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGroupKey && typ == proto.Resp(proto.TypeGetGroupKey) {
			if v, err := proto.UnmarshalGroupKeyView(body); err == nil {
				stale = v.Key
			}
		}
		return typ, body
	})
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 0 || stale == nil {
		t.Fatalf("the rekey-0 key: %+v %v", k, err)
	}
	tp.setEdit(nil)

	tm.groupChange(true, nil, []string{"m3"})
	if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rekey != 1 {
		t.Fatalf("m1's re-key: %+v", r)
	}
	rid := tm.groupAsk("m2", item)
	tm.sync("alice")
	var rb []byte
	for _, b := range tm.cl["alice"].Inbox().Requests {
		if pr, err := tm.cl["alice"].DecodeRequest(b); err == nil && pr.Request.RequestID == rid {
			rb = b
		}
	}
	if rb == nil {
		t.Fatal("alice has no group request")
	}

	_, server, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A key at the current rekey whose generator is not in the group is
	// the server's doing, never a re-key in progress (a generator leaving
	// raises the rekey): ErrRefused. A superseded key is "not complete
	// yet" at the current rekey: ErrGroupKeyPending.
	swaps := map[string]struct {
		rec  []byte
		want error
	}{
		"the server's own key":           {swappedKey(t, tm.teamID, testGroup, 1, server), ErrRefused},
		"a key by the removed member m3": {swappedKey(t, tm.teamID, testGroup, 1, tm.ids["m3"].Sign), ErrRefused},
		"m1's superseded rekey-0 key":    {stale, ErrGroupKeyPending},
		// An older key by someone never in the team is no re-key in
		// progress either (P3-18 covers generators who left).
		"the server's own key at rekey 0": {swappedKey(t, tm.teamID, testGroup, 0, server), ErrRefused},
		// Above the group's rekey, still so after the refresh (review
		// round 2): refused, not "sync and try again" for ever.
		"the server's own key at rekey 2": {swappedKey(t, tm.teamID, testGroup, 2, server), ErrRefused},
		"m3's key at rekey 2":             {swappedKey(t, tm.teamID, testGroup, 2, tm.ids["m3"].Sign), ErrRefused},
		// Above the group's rekey and signed by a member still in it
		// (groupkey ErrStale): a refresh, then refused (review I2).
		"m1's key at rekey 2": {swappedKey(t, tm.teamID, testGroup, 2, tm.ids["m1"].Sign), ErrRefused},
		// An older key wearing the departed m3's id, signed by the server:
		// its signature does not verify, so it is not P3-18's "generator
		// left" (review round 2).
		"a forged rekey-0 key in m3's name": {wearing(t, tm.teamID, testGroup, 0, server, tm.kid("m3")), ErrRefused},
	}
	for name, sw := range swaps {
		rec := sw.rec
		tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
			if req != proto.TypeGetGroupKey || typ != proto.Resp(proto.TypeGetGroupKey) {
				return typ, body
			}
			v, err := proto.UnmarshalGroupKeyView(body)
			if err != nil {
				t.Errorf("%s: the server's key view: %v", name, err)
				return typ, body
			}
			v.Key, v.Complete, v.Wrap = rec, true, nil // an approver holds no wrap
			return typ, v.Marshal()
		})
		posted := tp.count(proto.TypePostApproval)
		if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err == nil {
			t.Fatalf("%s: GroupKey accepted %+v", name, k)
		} else if !errors.Is(err, sw.want) {
			t.Fatalf("%s: GroupKey: %v, want %v", name, err, sw.want)
		}
		pr, err := tm.cl["alice"].PrepareApprove(ctx(t), rb)
		if !errors.Is(err, sw.want) || pr.GroupKey != nil {
			t.Fatalf("%s: PrepareApprove: key %+v, %v", name, pr.GroupKey, err)
		}
		if _, err := tm.cl["alice"].Approve(ctx(t), pr, time.Hour, 0, items.RightsUse, "ok"); err == nil {
			t.Fatalf("%s: Approve after a refused prepare", name)
		}
		if n := tp.count(proto.TypePostApproval); n != posted {
			t.Fatalf("%s: %d approvals posted", name, n-posted)
		}
	}

	// The honest answer: approved, and m2 opens the grant.
	tp.setEdit(nil)
	pr := tm.prepare("alice", rid)
	if pr.GroupKey == nil || pr.GroupKey.Rekey != 1 {
		t.Fatalf("the honest key: %+v", pr.GroupKey)
	}
	tm.approve("alice", pr, 0)
	tm.sync("m2")
	tm.use("m2", item, "s3cret")
}

// TestGroupKeyStateLags (review I-1): m2's state lags at rekey 0 when an
// entry removes m3 and adds m4 (rekey 1), and m4 makes the rekey-1 key.
// The honest server's latest key is by a generator m2's state does not
// have in the group, above m2's rekey: one look on that state is
// ErrGroupChanged (sync and try again), not ErrRefused; GroupKey
// refreshes the state and gets the key.
func TestGroupKeyStateLags(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2", "m3")
	tm.admit("m4", "ops")
	tm.groupJobs("m1")
	tm.groupChange(false, []string{"m4"}, []string{"m3"}) // only alice and bob sync
	if r := tm.groupJobs("m4"); len(r.Keys) != 1 || r.Keys[0].Rekey != 1 {
		t.Fatalf("m4's key job: %+v", r)
	}
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 0 {
		t.Fatalf("m2's state is at rekey %d, want 0 (lagging)", g.Rekey)
	}
	// One look on the lagging state (as a member's use or job sees it).
	st := tm.cl["m2"].State()
	err := tm.cl["m2"].do(ctx(t), func(s *session) error {
		_, err := s.currentGroupKey(st, testGroup)
		return err
	})
	if !errors.Is(err, ErrGroupChanged) || errors.Is(err, ErrRefused) {
		t.Fatalf("a lagging state's look: %v, want ErrGroupChanged", err)
	}
	// GroupKey refreshes the state and accepts the key (review round 2).
	if k, err := tm.cl["m2"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 || k.Generator != tm.kid("m4") {
		t.Fatalf("GroupKey on a lagging state: %+v %v", k, err)
	}
	if g, _ := tm.cl["m2"].State().Group(testGroup); g.Rekey != 1 {
		t.Fatalf("m2's state after GroupKey: rekey %d", g.Rekey)
	}
}

// TestLaggingApproverNewcomerKey (review round 2): m4 joins the group in
// an add-only entry (no re-key) that only alice and bob sync, and makes
// the group's first key (any member may: none is stored). dave and erin,
// admins whose states predate the entry, see a key at the current rekey
// whose generator their state does not have in the group: PrepareApprove
// (dave) and GroupKey (erin) refresh the state, find m4 in the group and
// accept the key, and the grant opens for m1.
func TestLaggingApproverNewcomerKey(t *testing.T) {
	tm, _ := groupTeam(t, "m1")
	tm.makeAdmin("dave", "ops")
	tm.makeAdmin("erin", "ops")
	tm.admit("m4", "ops")
	item := tm.put(items.TierStandard, "s3cret") // dave holds a share
	rid := tm.groupAsk("m1", item)
	tm.sync("dave")
	tm.groupChange(false, []string{"m4"}, nil)
	if r := tm.groupJobs("m4"); len(r.Keys) != 1 || r.Keys[0].Rekey != 0 {
		t.Fatalf("m4's first key: %+v", r)
	}
	for _, n := range []string{"dave", "erin"} {
		if tm.cl[n].State().InGroup(testGroup, tm.kid("m4")) {
			t.Fatalf("%s's state already has m4 in the group", n)
		}
	}
	if k, err := tm.cl["erin"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 0 || k.Generator != tm.kid("m4") {
		t.Fatalf("erin's GroupKey: %+v %v", k, err)
	}
	var rb []byte
	for _, b := range tm.cl["dave"].Inbox().Requests {
		if pr, err := tm.cl["dave"].DecodeRequest(b); err == nil && pr.Request.RequestID == rid {
			rb = b
		}
	}
	if rb == nil {
		t.Fatal("dave has no group request")
	}
	pr, err := tm.cl["dave"].PrepareApprove(ctx(t), rb)
	if err != nil || pr.GroupKey == nil || pr.GroupKey.Generator != tm.kid("m4") {
		t.Fatalf("dave's PrepareApprove: %+v %v", pr.GroupKey, err)
	}
	if !tm.cl["dave"].State().InGroup(testGroup, tm.kid("m4")) {
		t.Fatal("dave's state was not refreshed")
	}
	tm.approve("dave", pr, 0)
	tm.sync("m1")
	tm.use("m1", item, "s3cret")
}
