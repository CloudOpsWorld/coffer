package server

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Group grants on the server (plan 3, Task 6): requests for a group,
// approvals sealed to the group key, releases to each current member, the
// member-only grant list and key fetch.

var (
	gItem  = [16]byte{0x71}
	oncall = [16]byte{0x0c, 0xa1}
	devG   = [16]byte{0xde, 0x01}
)

// groupCreate creates group id in scope, signed by f1 and f2.
func (f *fx) groupCreate(id [16]byte, scope, name string) {
	f.t.Helper()
	f.apply(mkEntry(teamlog.KindGroupCreate, teamlog.GroupCreate{Header: f.header(), GroupID: id, Scope: scope, Name: name}.Marshal(), f.f1, f.f2))
}

func sortedKids(ps []*identity.Identity) [][32]byte {
	var out [][32]byte
	for _, p := range ps {
		out = append(out, kid(p))
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// groupMembers adds and removes members of group id, signed by f1 and f2.
func (f *fx) groupMembers(id [16]byte, add, remove []*identity.Identity) {
	f.t.Helper()
	body := teamlog.GroupMembers{Header: f.header(), GroupID: id, Add: sortedKids(add), Remove: sortedKids(remove)}
	f.apply(mkEntry(teamlog.KindGroupMembers, body.Marshal(), f.f1, f.f2))
}

// groupFx is the team (f1 and f2 team admins, m1 and m2 in ops) with the
// group oncall of ops holding m1 and m2, standard policy k, version 1 of
// gItem, and a complete key at rekey 0 when key is set. For k above 1, m3
// joins ops as a scope admin (k 2 needs three admins).
func groupFx(t *testing.T, k uint8, key bool) (*fx, items.Built, groupkey.Key) {
	t.Helper()
	f := newFx(t)
	f.team()
	f.groupCreate(oncall, "ops", "oncall")
	f.groupMembers(oncall, []*identity.Identity{f.m1, f.m2}, nil)
	if k > 1 {
		f.addMember(f.m3, "m3", "ops")
		f.scopeAdmin(f.m3, "ops", true)
		f.setPolicy("ops", items.TierStandard, k)
	}
	ver := f.putItem(gItem, "ops", items.TierStandard)
	var gk groupkey.Key
	if key {
		gk = PutGroupKeyForTest(t, f.s, oncall, 0, true)
	}
	return f, ver, gk
}

// groupRequestSigned is requester's signed request for item for group.
func (f *fx) groupRequestSigned(requester *identity.Identity, item, group [16]byte) (wire.Signed, [16]byte) {
	f.t.Helper()
	var rid [16]byte
	rand.Read(rid[:])
	s, err := items.NewRequest(requester, items.Request{RequestID: rid, ItemID: item, Want: groupGrantLife, Group: group})
	if err != nil {
		f.t.Fatal(err)
	}
	return s, rid
}

// postGroupRequest posts requester's request for item for group and
// returns its id.
func (f *fx) postGroupRequest(requester *identity.Identity, item, group [16]byte) [16]byte {
	f.t.Helper()
	s, rid := f.groupRequestSigned(requester, item, group)
	f.ok(f.sess(requester), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal()}.Marshal())
	return rid
}

// storeGroupRequest stores requester's request for item for group directly
// (no checks, no mail) and returns its id.
func (f *fx) storeGroupRequest(requester *identity.Identity, item, group [16]byte) [16]byte {
	f.t.Helper()
	s, rid := f.groupRequestSigned(requester, item, group)
	var none wire.Enc
	items.EncodeEnvelopes(&none, nil)
	if _, err := f.s.st.PutRequest(rid, s.Marshal(), none.Out(), f.clk.Now().Unix()); err != nil {
		f.t.Fatal(err)
	}
	return rid
}

// groupGrantLife is how long the group requests and approvals of these
// tests last (a test that outlives GroupKeyLife raises it).
var groupGrantLife = time.Hour

// groupApproval is approver's approval of request rid of requester, sealed
// to gk, use only, with uses, for groupGrantLife; with its reason
// envelopes and grant id.
func (f *fx) groupApproval(ver items.Built, approver, requester *identity.Identity, rid [16]byte, gk groupkey.Key, uses uint32) (wire.Signed, []items.Envelope, [16]byte) {
	f.t.Helper()
	app := items.Approval{RequestID: rid, NotBefore: f.clk.Now().Add(-time.Minute).Unix(), NotAfter: f.clk.Now().Add(groupGrantLife).Unix(),
		Uses: uses, Rights: items.RightsUse}
	envs, err := items.SealApprovalReason(f.s.cur, ver.Version, kid(approver), requester.Public(), &app, "on call")
	if err != nil {
		f.t.Fatal(err)
	}
	app.Grantee = kid(requester)
	s, err := items.ApproveGroup(ver.Version, ver.Def, recFor(ver, approver), approver, gk, app)
	if err != nil {
		f.t.Fatal(err)
	}
	a, err := items.UnmarshalApproval(s.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return s, envs, a.GrantID
}

// postGroupApproval posts approver's group approval and returns the
// outcome and the grant id.
func (f *fx) postGroupApproval(ver items.Built, approver, requester *identity.Identity, rid [16]byte, gk groupkey.Key, uses uint32) (*proto.Error, [16]byte) {
	f.t.Helper()
	s, envs, id := f.groupApproval(ver, approver, requester, rid, gk, uses)
	_, perr, _ := call(f.t, f.s, f.sess(approver), proto.TypePostApproval, postBody(s, envs))
	return perr, id
}

// groupGrant is a complete group grant: requester's posted request,
// approved by f1 (k 1).
func (f *fx) groupGrant(ver items.Built, requester *identity.Identity, gk groupkey.Key, uses uint32) [16]byte {
	f.t.Helper()
	rid := f.postGroupRequest(requester, gItem, oncall)
	perr, id := f.postGroupApproval(ver, f.f1, requester, rid, gk, uses)
	if perr != nil {
		f.t.Fatalf("group approval: %v", perr)
	}
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
		f.t.Fatalf("group grant not complete: %v", err)
	}
	return id
}

// groupGrants is id's GroupGrants after after.
func (f *fx) groupGrants(id *identity.Identity, after [16]byte) proto.GroupGrantList {
	f.t.Helper()
	l, err := proto.UnmarshalGroupGrantList(f.ok(f.sess(id), proto.TypeGroupGrants, proto.GroupGrantsReq{After: after}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

// getGroupKey is id's GetGroupKey of group at rekey.
func (f *fx) getGroupKey(id *identity.Identity, group [16]byte, rekey uint32) (proto.GroupKeyView, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeGetGroupKey, proto.GroupKeyReq{Group: group, Rekey: rekey}.Marshal())
	if perr != nil {
		return proto.GroupKeyView{}, perr
	}
	v, err := proto.UnmarshalGroupKeyView(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	return v, nil
}

// TestGroupGrantFlow: m1 requests for oncall and f1 approves; m2, who did
// not request, finds the grant in GroupGrants, reads it and gets W sealed
// to itself, and the release records m2. Only the requester is mailed.
func TestGroupGrantFlow(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)

	l := f.groupGrants(f.m2, [16]byte{})
	if len(l.IDs) != 1 || l.IDs[0] != id || l.More {
		t.Fatalf("group grants: %+v", l)
	}
	v, perr := f.getGrant(f.m2, id)
	if perr != nil || !v.Complete || len(v.Approvals) != 1 || v.RewrapRekey != 0 || len(v.Rewraps) != 0 {
		t.Fatalf("m2's view: %+v %v", v, perr)
	}
	sealed, perr := f.fetchW(f.m2, id)
	if perr != nil {
		t.Fatal(perr)
	}
	if w, err := f.m2.Open(proto.InfoW, sealed); err != nil || !bytes.Equal(w, ver.Version.W) {
		t.Fatalf("W for m2: %v", err)
	}
	rs, err := f.s.st.Releases(id)
	if err != nil || len(rs) != 1 || rs[0].Member != kid(f.m2) {
		t.Fatalf("releases: %+v %v", rs, err)
	}
	if ms := f.grantMails(f.m1); len(ms) != 1 || !bytes.Equal(ms[0], id[:]) {
		t.Fatalf("requester's grant mails: %d", len(ms))
	}
	if n := len(f.grantMails(f.m2)); n != 0 {
		t.Fatalf("m2 got %d grant mails", n)
	}
	// A personal grant is not in the group list, and an outsider of the
	// group has none.
	f.addMember(f.m3, "m3", "ops")
	if l := f.groupGrants(f.m3, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("an outsider's group grants: %+v", l)
	}
	_, perr = f.getGrant(f.m3, id)
	f.wantCode(perr, proto.CodeNotFound, "an outsider's GetGrant")
	_, perr = f.fetchW(f.m3, id)
	f.wantCode(perr, proto.CodeNoGrant, "an outsider's FetchW")
}

// TestGroupGrantsPaging: GroupGrants pages ascending after After, at most
// GroupGrantsPage ids with More, and leaves out expired grants and those
// of a superseded version.
func TestGroupGrantsPaging(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	a := f.groupGrant(ver, f.m1, gk, 0)
	b := f.groupGrant(ver, f.m2, gk, 0)
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	old := GroupGrantsPage
	GroupGrantsPage = 1
	t.Cleanup(func() { GroupGrantsPage = old })
	l := f.groupGrants(f.m1, [16]byte{})
	if len(l.IDs) != 1 || l.IDs[0] != a || !l.More {
		t.Fatalf("first page: %+v", l)
	}
	l = f.groupGrants(f.m1, a)
	if len(l.IDs) != 1 || l.IDs[0] != b || l.More {
		t.Fatalf("second page: %+v", l)
	}
	GroupGrantsPage = proto.MaxGroupGrants + 10 // treated as MaxGroupGrants
	if l := f.groupGrants(f.m1, [16]byte{}); len(l.IDs) != 2 || l.More {
		t.Fatalf("over the cap: %+v", l)
	}
	f.clk.Add(2 * time.Hour)
	if l := f.groupGrants(f.m1, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("expired grants listed: %+v", l)
	}
}

// TestGroupGrantsSuperseded: a grant of a version that is no longer the
// item's current one is not listed.
func TestGroupGrantsSuperseded(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.groupGrant(ver, f.m1, gk, 0)
	v2 := f.newVersion(gItem, "ops", 2, items.TierStandard, []byte("v2"), f.f1)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(v2, nil))
	if l := f.groupGrants(f.m1, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("a superseded version's grant listed: %+v", l)
	}
}

// TestGroupRequestNotMember: a request for a group the requester is not
// in is CodeNotMember.
func TestGroupRequestNotMember(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	night := [16]byte{0x0c, 0xa2}
	f.groupCreate(night, "ops", "night")
	f.groupMembers(night, []*identity.Identity{f.m1}, nil)
	s, _ := f.groupRequestSigned(f.m2, gItem, night)
	f.refused(f.sess(f.m2), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal()}.Marshal(), proto.CodeNotMember)
}

// TestGroupRequestOtherScope: a request naming a group of eng for an ops
// item is refused when posted, and an approval answering such a stored
// request is refused by checkRequest.
func TestGroupRequestOtherScope(t *testing.T) {
	f, ver, _ := groupFx(t, 1, false)
	f.addMember(f.m1, "m1", "eng")
	f.groupCreate(devG, "eng", "dev")
	f.groupMembers(devG, []*identity.Identity{f.m1}, nil)
	s, _ := f.groupRequestSigned(f.m1, gItem, devG)
	perr := f.refused(f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal()}.Marshal(), proto.CodeRefused)
	if perr.Msg != "request: the group is not of the item's scope" {
		t.Fatalf("message %q", perr.Msg)
	}
	dk := PutGroupKeyForTest(t, f.s, devG, 0, true)
	rid := f.storeGroupRequest(f.m1, gItem, devG)
	perr, id := f.postGroupApproval(ver, f.f1, f.m1, rid, dk, 0)
	f.wantCode(perr, proto.CodeRefused, "an approval of another scope's group request")
	if perr.Msg != "approval: the request's group is not of the item's scope" {
		t.Fatalf("message %q", perr.Msg)
	}
	if _, err := f.s.st.Grant(id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused approval was stored: %v", err)
	}
}

// TestGroupRequestApprovalMismatch: a personal approval of a group request
// and a group approval of a personal request are refused: the grant id does
// not bind the group, the server does.
func TestGroupRequestApprovalMismatch(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	rid := f.storeGroupRequest(f.m1, gItem, oncall)
	s, envs, _ := f.mkApprovalFor(ver, f.f1, f.m1, rid, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(s, envs), proto.CodeRefused)

	prid := f.storeRequest(f.m1, gItem)
	perr, _ := f.postGroupApproval(ver, f.f1, f.m1, prid, gk, 0)
	f.wantCode(perr, proto.CodeRefused, "a group approval of a personal request")
}

// TestGroupRequesterLeftGroupBeforeApproval: the requester must be in the
// group at the first approval (CodeNotMember).
func TestGroupRequesterLeftGroupBeforeApproval(t *testing.T) {
	f, ver, _ := groupFx(t, 1, true)
	rid := f.postGroupRequest(f.m1, gItem, oncall)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m1})
	gk1 := PutGroupKeyForTest(t, f.s, oncall, 1, true)
	perr, _ := f.postGroupApproval(ver, f.f1, f.m1, rid, gk1, 0)
	f.wantCode(perr, proto.CodeNotMember, "approval of a request whose requester left the group")
}

// TestGroupRequesterLeftScope (PF3-4): the requester leaving the scope
// ends the grant for itself, not for the group.
func TestGroupRequesterLeftScope(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.holdWraps(gk, f.m2)          // m2 stays a holder of the key: no P3-19 revocation
	f.addMember(f.m1, "m1", "eng") // m1 stays a team member
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.removeMember(f.m1, "ops")
	_, perr := f.fetchW(f.m1, id)
	f.wantCode(perr, proto.CodeNoGrant, "the requester after leaving the scope")
	sealed, perr := f.fetchW(f.m2, id)
	if perr != nil {
		t.Fatal(perr)
	}
	if w, err := f.m2.Open(proto.InfoW, sealed); err != nil || !bytes.Equal(w, ver.Version.W) {
		t.Fatalf("W for m2: %v", err)
	}
}

// TestGroupUnreadyClearedByKey (PF3-5): a pending group grant that holds
// its approvals while its group key is incomplete is refused by
// completeReady (CodeGroupKeyPending) and not marked unready: it is read
// at every tick. Once the key completes, with no log entry, the next tick
// completes it.
func TestGroupUnreadyClearedByKey(t *testing.T) {
	f, ver, _ := groupFx(t, 1, false)
	gk := PutGroupKeyForTest(t, f.s, oncall, 0, false)
	rid := f.storeGroupRequest(f.m1, gItem, oncall)
	s, envs, id := f.groupApproval(ver, f.f1, f.m1, rid, gk, 0)
	var enc wire.Enc
	items.EncodeEnvelopes(&enc, envs)
	meta := store.Grant{ItemID: gItem, RequestID: rid, Grantee: kid(f.m1), Group: oncall, GroupRekey: 0, V: 1, Epoch: 0, Scope: "ops",
		NotAfter: f.clk.Now().Add(time.Hour).Unix(), Created: f.clk.Now().Unix()}
	if _, err := f.s.st.AddApproval(id, meta, store.StoredApproval{Signed: s.Marshal(), Envelopes: enc.Out()}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	completeReadHook = func(g [16]byte) {
		if g == id {
			reads++
		}
	}
	t.Cleanup(func() { completeReadHook = nil })
	f.s.mu.Lock()
	perr := f.s.completeGrant(must(f.s.st.Grant(id)), f.clk.Now())
	f.s.mu.Unlock()
	f.wantCode(perr, proto.CodeGroupKeyPending, "completion without a complete key")
	for range 3 {
		f.s.tick(f.clk.Add(time.Second))
	}
	if reads != 3 {
		t.Fatalf("%d reads in 3 ticks: a key-pending refusal was cached", reads)
	}
	f.s.mu.Lock()
	_, marked := f.s.unready[id]
	f.s.mu.Unlock()
	if marked {
		t.Fatal("the grant is marked unready")
	}
	if g, err := f.s.st.Grant(id); err != nil || g.Complete {
		t.Fatalf("completed without a key: %v", err)
	}
	PutGroupKeyForTest(t, f.s, oncall, 0, true)
	f.s.tick(f.clk.Add(time.Second))
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
		t.Fatalf("not completed once the key completed: %v", err)
	}
	if n := len(f.grantMails(f.m1)); n != 1 {
		t.Fatalf("%d grant mails", n)
	}
}

// holdWraps stores placeholder wraps of gk (a PutGroupKeyForTest key) for
// members directly in the store, so that they count as holders of it: a
// removal then re-keys the group without orphaning its grants (P3-19).
func (f *fx) holdWraps(gk groupkey.Key, members ...*identity.Identity) {
	f.t.Helper()
	ws := make(map[[32]byte][]byte)
	for _, m := range members {
		ws[kid(m)] = []byte("placeholder wrap")
	}
	if _, err := f.s.st.PutGroupWraps(gk.GroupID, gk.Rekey, gk.Hash(), ws); err != nil {
		f.t.Fatal(err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestGroupUnreadyMarkKey: the unready mark of a group grant carries the
// group's latest complete rekey (NoRekey without one), a personal grant's
// 0.
func TestGroupUnreadyMarkKey(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	g := store.Grant{Group: oncall, V: 1}
	f.s.mu.Lock()
	m := f.s.unreadyMarkOf(g)
	f.s.mu.Unlock()
	if m.gkey != proto.NoRekey {
		t.Fatalf("no complete key: gkey %d", m.gkey)
	}
	PutGroupKeyForTest(t, f.s, oncall, 0, true)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	PutGroupKeyForTest(t, f.s, oncall, 1, true)
	f.s.mu.Lock()
	m = f.s.unreadyMarkOf(g)
	p := f.s.unreadyMarkOf(store.Grant{V: 1})
	f.s.mu.Unlock()
	if m.gkey != 1 || p.gkey != 0 {
		t.Fatalf("gkey %d, personal %d", m.gkey, p.gkey)
	}
}

// TestGroupApprovalByMemberRefused: an admin in the grantee group may not
// approve (CodeSelfApproval).
func TestGroupApprovalByMemberRefused(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.addMember(f.f1, "alice", "ops")
	f.groupMembers(oncall, []*identity.Identity{f.f1}, nil)
	rid := f.postGroupRequest(f.m2, gItem, oncall)
	perr, id := f.postGroupApproval(ver, f.f1, f.m2, rid, gk, 0)
	f.wantCode(perr, proto.CodeSelfApproval, "an approver in the group")
	if perr.Msg != "an approver may not be in the grantee group" {
		t.Fatalf("message %q", perr.Msg)
	}
	if _, err := f.s.st.Grant(id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused approval was stored: %v", err)
	}
	// f2, outside the group, may.
	if perr, _ := f.postGroupApproval(ver, f.f2, f.m2, rid, gk, 0); perr != nil {
		t.Fatal(perr)
	}
}

// TestGroupNoApproversStuck: with fewer admins outside the group than the
// grant needs, a group approval is CodeStuck.
func TestGroupNoApproversStuck(t *testing.T) {
	f, ver, gk := groupFx(t, 2, true)
	f.addMember(f.f1, "alice", "ops")
	f.groupMembers(oncall, []*identity.Identity{f.f1, f.m3}, nil)
	rid := f.postGroupRequest(f.m2, gItem, oncall)
	perr, _ := f.postGroupApproval(ver, f.f2, f.m2, rid, gk, 0)
	f.wantCode(perr, proto.CodeStuck, "one admin outside the group for k 2")
}

// TestGroupApprovalNoKey: a group whose current rekey has no complete key
// takes no approval (CodeGroupKeyPending), and nothing is stored.
func TestGroupApprovalNoKey(t *testing.T) {
	f, ver, _ := groupFx(t, 1, false)
	gk := PutGroupKeyForTest(t, f.s, oncall, 0, false)
	rid := f.postGroupRequest(f.m1, gItem, oncall)
	perr, id := f.postGroupApproval(ver, f.f1, f.m1, rid, gk, 0)
	f.wantCode(perr, proto.CodeGroupKeyPending, "an approval with no complete key")
	if _, err := f.s.st.Grant(id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored: %v", err)
	}
}

// TestGroupApprovalWrongKey: an approval sealed to another key at the
// current rekey than the complete one is CodeGroupChanged.
func TestGroupApprovalWrongKey(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	other := gk
	// Another key record, so another hash: the last byte is in the X25519
	// half, where any value is a usable public key.
	other.Public = bytes.Clone(gk.Public)
	other.Public[len(other.Public)-1] ^= 1
	if other.Hash() == gk.Hash() {
		t.Fatal("the same key hash")
	}
	rid := f.postGroupRequest(f.m1, gItem, oncall)
	perr, _ := f.postGroupApproval(ver, f.f1, f.m1, rid, other, 0)
	f.wantCode(perr, proto.CodeGroupChanged, "an approval to another key")
}

// TestGroupPendingDroppedOnRemoval (P3-10): a removal re-keys the group; a
// pending grant at the old rekey is stale: a joining approval is
// CodeGroupChanged and drops it, tick drops another, and a fresh approval
// at the new key works.
func TestGroupPendingDroppedOnRemoval(t *testing.T) {
	f, ver, gk := groupFx(t, 2, true)
	rid1 := f.postGroupRequest(f.m1, gItem, oncall)
	rid2 := f.postGroupRequest(f.m1, gItem, oncall)
	perr, id1 := f.postGroupApproval(ver, f.f1, f.m1, rid1, gk, 0)
	if perr != nil {
		t.Fatal(perr)
	}
	perr, id2 := f.postGroupApproval(ver, f.f1, f.m1, rid2, gk, 0)
	if perr != nil {
		t.Fatal(perr)
	}
	ps := f.pendingGrants(f.f2)
	if len(ps) != 2 || ps[0].Group != oncall || ps[1].Group != oncall {
		t.Fatalf("pending list: %+v", ps)
	}
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	if ps := f.pendingGrants(f.f2); len(ps) != 0 {
		t.Fatalf("stale pending grants listed: %+v", ps)
	}
	_, perr = f.getGrant(f.f2, id1)
	f.wantCode(perr, proto.CodeNotFound, "GetGrant of a stale pending grant")
	perr, _ = f.postGroupApproval(ver, f.f2, f.m1, rid1, gk, 0)
	f.wantCode(perr, proto.CodeGroupChanged, "a joining approval at the old rekey")
	if _, err := f.s.st.Grant(id1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the stale grant was kept: %v", err)
	}
	if _, err := f.s.st.Grant(id2); err != nil {
		t.Fatalf("the other grant before tick: %v", err)
	}
	f.s.tick(f.clk.Add(time.Second))
	if _, err := f.s.st.Grant(id2); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tick kept the stale grant: %v", err)
	}
	// The new key completes: fresh approvals at it complete the grant.
	gk1 := PutGroupKeyForTest(t, f.s, oncall, 1, true)
	if perr, _ := f.postGroupApproval(ver, f.f1, f.m1, rid1, gk1, 0); perr != nil {
		t.Fatal(perr)
	}
	if perr, _ := f.postGroupApproval(ver, f.f2, f.m1, rid1, gk1, 0); perr != nil {
		t.Fatal(perr)
	}
	if g, err := f.s.st.Grant(id1); err != nil || !g.Complete || g.GroupRekey != 1 {
		t.Fatalf("the fresh grant: %v %+v", err, g)
	}
}

// TestGroupDeletedPendingStale: a pending grant of a deleted group is
// stale and dropped at tick.
func TestGroupDeletedPendingStale(t *testing.T) {
	f, ver, gk := groupFx(t, 2, true)
	rid := f.postGroupRequest(f.m1, gItem, oncall)
	perr, id := f.postGroupApproval(ver, f.f1, f.m1, rid, gk, 0)
	if perr != nil {
		t.Fatal(perr)
	}
	f.apply(mkEntry(teamlog.KindGroupDelete, teamlog.GroupDelete{Header: f.header(), GroupID: oncall}.Marshal(), f.f1, f.f2))
	f.s.tick(f.clk.Add(time.Second))
	if _, err := f.s.st.Grant(id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a deleted group's pending grant was kept: %v", err)
	}
}

// TestRemovedMemberRefusedAtOnce: once the removal entry is appended, the
// removed member gets no W and no view, before any re-key.
func TestRemovedMemberRefusedAtOnce(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.holdWraps(gk, f.m1) // m1 stays a holder of the key: no P3-19 revocation
	id := f.groupGrant(ver, f.m1, gk, 0)
	if _, perr := f.fetchW(f.m2, id); perr != nil {
		t.Fatal(perr)
	}
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	_, perr := f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodeNoGrant, "a removed member's FetchW")
	_, perr = f.getGrant(f.m2, id)
	f.wantCode(perr, proto.CodeNotFound, "a removed member's GetGrant")
	if l := f.groupGrants(f.m2, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("a removed member's group grants: %+v", l)
	}
	if _, perr := f.fetchW(f.m1, id); perr != nil {
		t.Fatalf("a remaining member: %v", perr)
	}
}

// TestGroupGrantRewraps: after a re-key, GetGrant carries the re-wraps at
// the latest complete rekey above the grant's.
func TestGroupGrantRewraps(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.holdWraps(gk, f.m1) // m1 stays a holder of the key: no P3-19 revocation
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	PutGroupKeyForTest(t, f.s, oncall, 1, false)
	rw := [][]byte{[]byte("a re-wrap")}
	if err := f.s.st.PutRewraps(id, 1, rw); err != nil {
		t.Fatal(err)
	}
	// Not complete yet: the view carries none.
	if v, perr := f.getGrant(f.m1, id); perr != nil || v.RewrapRekey != 0 || len(v.Rewraps) != 0 {
		t.Fatalf("view during the re-key: %+v %v", v, perr)
	}
	PutGroupKeyForTest(t, f.s, oncall, 1, true)
	v, perr := f.getGrant(f.m1, id)
	if perr != nil || v.RewrapRekey != 1 || len(v.Rewraps) != 1 || !bytes.Equal(v.Rewraps[0], rw[0]) {
		t.Fatalf("view after the re-key: %+v %v", v, perr)
	}
}

// TestGroupSharedUses: the use count is the group's (P3-7).
func TestGroupSharedUses(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 1)
	if _, perr := f.fetchW(f.m1, id); perr != nil {
		t.Fatal(perr)
	}
	_, perr := f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodeExhausted, "the second member's use of a one-use grant")
}

// TestGroupGrantRevoke: the requester or an admin may revoke a group
// grant, another member may not; a revoked grant leaves GroupGrants, and
// only the requester is mailed.
func TestGroupGrantRevoke(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	a := f.groupGrant(ver, f.m1, gk, 0)
	b := f.groupGrant(ver, f.m1, gk, 0)
	f.refused(f.sess(f.m2), proto.TypeRevoke, proto.GrantID{ID: a}.Marshal(), proto.CodeNotAdmin)
	f.ok(f.sess(f.m1), proto.TypeRevoke, proto.GrantID{ID: a}.Marshal())
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: b}.Marshal())
	if l := f.groupGrants(f.m2, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("revoked grants listed: %+v", l)
	}
	_, perr := f.fetchW(f.m2, a)
	f.wantCode(perr, proto.CodeRevoked, "a revoked group grant")
	if n := len(f.mailOf(f.m1, proto.MailRevoked)); n != 2 {
		t.Fatalf("the requester got %d revocation notices", n)
	}
	if n := len(f.mailOf(f.m2, proto.MailRevoked)); n != 0 {
		t.Fatalf("another member got %d revocation notices", n)
	}
}

// TestGroupDeletedGrantsStop (P3-11): every grant of a deleted group stops
// at once.
func TestGroupDeletedGrantsStop(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.apply(mkEntry(teamlog.KindGroupDelete, teamlog.GroupDelete{Header: f.header(), GroupID: oncall}.Marshal(), f.f1, f.f2))
	_, perr := f.fetchW(f.m1, id)
	f.wantCode(perr, proto.CodeNoGrant, "FetchW of a deleted group's grant")
	if l := f.groupGrants(f.m1, [16]byte{}); len(l.IDs) != 0 {
		t.Fatalf("a deleted group's grants listed: %+v", l)
	}
}

// TestGetGroupKeyVisibility: the key record goes to the group's members
// and the scope's admins, a wrap only to its member; anyone else gets
// CodeNotFound.
func TestGetGroupKeyVisibility(t *testing.T) {
	f, _, gk := groupFx(t, 1, true)
	wraps := map[[32]byte][]byte{kid(f.m1): []byte("wrap for m1"), kid(f.m2): []byte("wrap for m2")}
	if _, err := f.s.st.PutGroupWraps(oncall, 0, gk.Hash(), wraps); err != nil {
		t.Fatal(err)
	}
	rec, err := f.s.st.GroupKey(oncall, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.addMember(f.m3, "m3", "ops") // in the scope, not in the group
	_, perr := f.getGroupKey(f.m3, oncall, proto.LatestRekey)
	f.wantCode(perr, proto.CodeNotFound, "an outsider's GetGroupKey")
	_, perr = f.getGroupKey(f.m1, [16]byte{9}, proto.LatestRekey)
	f.wantCode(perr, proto.CodeNotFound, "an unknown group")
	_, perr = f.getGroupKey(f.m1, oncall, 5)
	f.wantCode(perr, proto.CodeNotFound, "a rekey with no key")

	v, perr := f.getGroupKey(f.f1, oncall, proto.LatestRekey)
	if perr != nil || !bytes.Equal(v.Key, rec.Signed) || !v.Complete || len(v.Wrap) != 0 {
		t.Fatalf("admin's view: %+v %v", v, perr)
	}
	for _, m := range []*identity.Identity{f.m1, f.m2} {
		for _, rk := range []uint32{proto.LatestRekey, 0} {
			v, perr := f.getGroupKey(m, oncall, rk)
			if perr != nil || !bytes.Equal(v.Key, rec.Signed) || !v.Complete || !bytes.Equal(v.Wrap, wraps[kid(m)]) {
				t.Fatalf("member's view (rekey %d): %+v %v", rk, v, perr)
			}
		}
	}
	// An attempt in progress is served with Complete false.
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	PutGroupKeyForTest(t, f.s, oncall, 1, false)
	if v, perr := f.getGroupKey(f.m1, oncall, 1); perr != nil || v.Complete || len(v.Wrap) != 0 {
		t.Fatalf("an attempt: %+v %v", v, perr)
	}
	if v, perr := f.getGroupKey(f.m1, oncall, proto.LatestRekey); perr != nil || !bytes.Equal(v.Key, rec.Signed) {
		t.Fatalf("latest during an attempt: %+v %v", v, perr)
	}
	_, perr = f.getGroupKey(f.m2, oncall, proto.LatestRekey)
	f.wantCode(perr, proto.CodeNotFound, "a removed member's GetGroupKey")
	// An admin of another scope only is not an admin of the group's.
	m4 := f.m4()
	f.addMember(m4, "m4", "eng")
	f.scopeAdmin(m4, "eng", true)
	_, perr = f.getGroupKey(m4, oncall, proto.LatestRekey)
	f.wantCode(perr, proto.CodeNotFound, "another scope's admin's GetGroupKey")
}

// TestGroupRequestTopTier (P3-1): a group request for a top item is
// CodeNotImplemented. A top version cannot be put (AcceptVersion), so one
// is stored directly.
func TestGroupRequestTopTier(t *testing.T) {
	f, ver, _ := groupFx(t, 1, true)
	topItem := [16]byte{0x72}
	tv := ver.Version
	tv.ItemID, tv.Tier = topItem, items.TierTop
	signed := wire.Sign(f.f1.Sign, items.DomainVersion, tv.Marshal())
	if err := f.s.st.PutVersion(store.Version{TeamID: testTeam, ItemID: topItem, V: 1, Signed: signed.Marshal(), W: tv.W,
		Def: ver.Def.Marshal()}, 0); err != nil {
		t.Fatal(err)
	}
	s, _ := f.groupRequestSigned(f.m1, topItem, oncall)
	f.refused(f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal()}.Marshal(), proto.CodeNotImplemented)
}

// TestGroupApproverJoinedGroup (P3-6): an approver who joins the group
// after approving ends the grant for every member, and FetchW says why.
func TestGroupApproverJoinedGroup(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.addMember(f.f1, "alice", "ops")
	f.groupMembers(oncall, []*identity.Identity{f.f1}, nil)
	_, perr := f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodeNoGrant, "a grant whose approver joined the group")
	if !strings.Contains(perr.Msg, "no longer applies") || !strings.Contains(perr.Msg, "approvers joined the group") {
		t.Fatalf("message %q", perr.Msg)
	}
}

// TestGroupRevokeByFormerRequester (final review M-4): a requester who
// has left the group (still in the team and the scope, or gone from the
// scope too) may no longer revoke the group's grant: only the requester
// while it still holds the grant, or an admin of the scope, may. Another
// member who is not the requester may not; an admin may.
func TestGroupRevokeByFormerRequester(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.addMember(f.m1, "m1", "eng") // m1 stays a team member
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.refused(f.sess(f.m2), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal(), proto.CodeNotAdmin)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m1}) // left the group, still in ops
	f.refused(f.sess(f.m1), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal(), proto.CodeNotAdmin)
	f.removeMember(f.m1, "ops") // and the scope
	f.refused(f.sess(f.m1), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal(), proto.CodeNotAdmin)
	// An admin of the scope still may (here the removal may have revoked
	// the grant already, P3-19: revoking again is no error).
	f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal())
	if g, err := f.s.st.Grant(id); err != nil || !g.Revoked {
		t.Fatalf("not revoked: %v", err)
	}
	_, perr := f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodeRevoked, "a member after an admin revoked")
}

// TestGroupRevokeFormerRequesterLiveGrant (M-4): with other members
// holding the key (no P3-19 revocation), a requester who left the group
// is refused and the grant stays live for the others.
func TestGroupRevokeFormerRequesterLiveGrant(t *testing.T) {
	f, _, _, _, a, _ := rekeyFx(t)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m1})
	f.refused(f.sess(f.m1), proto.TypeRevoke, proto.GrantID{ID: a}.Marshal(), proto.CodeNotAdmin)
	if g := must(f.s.st.Grant(a)); g.Revoked {
		t.Fatal("a former requester revoked a live group grant")
	}
}

// TestGroupRevokeByRequesterInGroup (M-4): the requester, still in the
// group, may revoke its group grant.
func TestGroupRevokeByRequesterInGroup(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.ok(f.sess(f.m1), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal())
	if g, err := f.s.st.Grant(id); err != nil || !g.Revoked {
		t.Fatalf("not revoked: %v", err)
	}
}

// reportBody is the TypeReportBad body of r signed by id.
func reportBody(id *identity.Identity, r proto.BadReport) []byte {
	r.TeamID = testTeam
	return proto.Blob{Data: wire.Sign(id.Sign, proto.DomainBadReport, r.Marshal()).Marshal()}.Marshal()
}

// short is the short id alert notes name a member by.
func short(id *identity.Identity) string { k := kid(id); return fmt.Sprintf("%x", k[:4]) }

// TestBadReportAlert (P6-15): a group member's report of a bad re-wrap is
// recorded (KindBadReport, read by the reporter and the admins of the
// scope, never by a member it names) and raises bad-wrap to the scope's
// admins but those it names (review I1: f1, the grant's approver and the
// version's author, gets nothing), Subject the reporter, its note naming
// the reporter and the signers and blaming no one. A repeat of the same
// (reporter, item, version) within the cooldown is only counted, and not
// recorded again (review I4). Refused: a report by a member outside the
// group, one naming a signer who made none of the reported bytes (review
// I2: one never in the team, or m2, a member with no part in them), one
// naming a grant of another group, and a bad wrap by a member holding no
// wrap of that key.
func TestBadReportAlert(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	from := f.s.ChainLen()
	r := proto.BadReport{What: proto.BadRewrap, Group: oncall, Rekey: 0, Grant: id, Signers: [][32]byte{kid(f.f1)}}
	at := f.s.ChainLen()
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r))
	recs := f.chainRecs(at)
	if len(recs) != 1 || recs[0].Kind != chain.KindBadReport || recs[0].Actor != kid(f.m1) || recs[0].Scope != "ops" ||
		recs[0].Item != gItem || recs[0].V != 1 || recs[0].Grant != id || recs[0].Group != oncall {
		t.Fatalf("records: %+v", recs)
	}
	as := f.ruleAlerts(f.f2, proto.RuleBadWrap)
	want := fmt.Sprintf("reported by %s; signers %s; blame not established", short(f.m1), short(f.f1))
	if len(as) != 1 || as[0].Subject != kid(f.m1) || as[0].Scope != "ops" || as[0].Grant != id || as[0].Item != gItem ||
		as[0].Group != oncall || as[0].Note != want {
		t.Fatalf("f2's bad-wrap alerts: %+v, want note %q", as, want)
	}
	for _, m := range []*identity.Identity{f.f1, f.m1, f.m2} {
		if as := f.ruleAlerts(m, proto.RuleBadWrap); len(as) != 0 {
			t.Fatalf("%s got %d bad-wrap alerts", short(m), len(as))
		}
	}
	// The record: the reporter and the unnamed admin read it; f1, named,
	// does not.
	if got := f.chainRead(f.sess(f.m1), at); !slices.Equal(got, []uint64{at}) {
		t.Fatalf("the reporter reads %v", got)
	}
	if got := f.chainRead(f.sess(f.f2), at); !slices.Equal(got, []uint64{at}) {
		t.Fatalf("an admin reads %v", got)
	}
	if got := f.chainRead(f.sess(f.f1), at); len(got) != 0 {
		t.Fatal("f1, named in the report, reads it")
	}
	// The same report again: only counted, not recorded.
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r))
	if as := f.ruleAlerts(f.f2, proto.RuleBadWrap); len(as) != 1 {
		t.Fatalf("a repeat within the cooldown alerted: %d", len(as))
	}
	// A bad wrap of the group key (no grant) is its own key; its makers
	// are the key's generator and the wrapper of the reporter's wrap.
	f.holdWraps(gk, f.m1)
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, proto.BadReport{What: proto.BadWrap, Group: oncall, Rekey: 0, Signers: [][32]byte{gk.Generator}}))
	if as := f.ruleAlerts(f.f2, proto.RuleBadWrap); len(as) != 2 || as[1].Grant != ([16]byte{}) || as[1].Group != oncall {
		t.Fatalf("a bad wrap's alert: %+v", as)
	}
	// Refusals.
	f.refused(f.sess(f.m2), proto.TypeReportBad, reportBody(f.m2, proto.BadReport{What: proto.BadWrap, Group: oncall, Rekey: 0,
		Signers: [][32]byte{gk.Generator}}), proto.CodeRefused) // m2 holds no wrap
	f.addMember(f.m3, "m3", "ops")
	f.refused(f.sess(f.m3), proto.TypeReportBad, reportBody(f.m3, r), proto.CodeRefused)
	f.refused(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m2, r), proto.CodeRefused)
	for _, sg := range [][32]byte{{0xee}, kid(f.m2)} {
		bad := r
		bad.Signers = [][32]byte{kid(f.f1), sg}
		f.refused(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, bad), proto.CodeRefused)
	}
	other := r
	other.Grant = [16]byte{0x99}
	f.refused(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, other), proto.CodeNotFound)
	f.refused(f.sess(f.m1), proto.TypeReportBad, []byte{1, 2, 3}, proto.CodeMalformed)
	n := 0
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindBadReport {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d bad-report records, want the 2 raised", n)
	}
}

// TestBadReportRecordOnce (review I4): a member repeating one report
// past the cooldown has it recorded once (its bytes are the same:
// badSeen), and a new report under a key whose cooldown runs is not
// recorded; each is still raised: the repeat past the cooldown alerts,
// carrying the one held back in Suppressed.
func TestBadReportRecordOnce(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	from := f.s.ChainLen()
	r := proto.BadReport{What: proto.BadRewrap, Group: oncall, Rekey: 0, Grant: id, Signers: [][32]byte{kid(f.f1)}}
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r))
	r2 := r
	r2.Note = "again, worded otherwise" // other bytes, the same cooldown key
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r2))
	if as := f.ruleAlerts(f.f2, proto.RuleBadWrap); len(as) != 1 {
		t.Fatalf("%d alerts before the cooldown ends", len(as))
	}
	f.clk.Add(AlertCooldown)
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r))
	n := 0
	for _, rec := range f.chainRecs(from) {
		if rec.Kind == chain.KindBadReport {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d bad-report records, want 1", n)
	}
	if as := f.ruleAlerts(f.f2, proto.RuleBadWrap); len(as) != 2 || as[1].Suppressed < 1 {
		t.Fatalf("the repeat past the cooldown: %+v", as)
	}
}

// TestBadReportRecordedKeysFull (review m-a): with the bad-wrap rule's
// cooldown keys all taken, an accepted report is still recorded, once
// per key: a repeat worded otherwise is not recorded again, and the
// alert is only counted in the rule's overflow.
func TestBadReportRecordedKeysFull(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.s.mu.Lock()
	f.s.alertKeysPerRule = 0 // the rule's share is full: no new key fits
	f.s.mu.Unlock()
	from := f.s.ChainLen()
	r := proto.BadReport{What: proto.BadRewrap, Group: oncall, Rekey: 0, Grant: id, Signers: [][32]byte{kid(f.f1)}}
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r))
	r2 := r
	r2.Note = "again, worded otherwise"
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, r2))
	var got []chain.Record
	for _, rec := range f.chainRecs(from) {
		if rec.Kind == chain.KindBadReport {
			got = append(got, rec)
		}
	}
	if len(got) != 1 || got[0].Actor != kid(f.m1) || got[0].Grant != id {
		t.Fatalf("bad-report records with the key share full: %+v, want the first report's only", got)
	}
	f.s.mu.Lock()
	over := f.s.alertOverflow[proto.RuleBadWrap]
	f.s.mu.Unlock()
	if over != 2 {
		t.Fatalf("overflow %d, want both reports counted", over)
	}
}

// TestBadReportExclude (review I1): the recipients of an alert are its
// scope's and the team's admins less its subject and those its
// exclusions name; with none left it is counted unsent.
func TestBadReportExclude(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	a := proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Subject: kid(f.m1),
		Note: fmt.Sprintf("reported by %s; signers %s; blame not established", short(f.m1), short(f.f1))}
	all := f.s.alertRecipients("ops", kid(f.m1))
	if !slices.Contains(all, kid(f.f1)) || !slices.Contains(all, kid(f.f2)) {
		t.Fatalf("recipients %x", all)
	}
	unsent := f.s.alertUnsent
	ds, none := f.s.batchDeliveries([]proto.Alert{a, a}, []alertExclude{{ids: [][32]byte{kid(f.f1)}}, {ids: all}})
	if len(none) != 1 || f.s.alertUnsent != unsent+1 {
		t.Fatalf("an alert with every admin excluded: %d unsent", len(none))
	}
	for _, d := range ds {
		if d.admin == kid(f.f1) {
			t.Fatal("an excluded admin is a recipient")
		}
	}
	if len(ds) != len(all)-1 {
		t.Fatalf("%d deliveries, want %d", len(ds), len(all)-1)
	}
}

// TestBadReportExcludeRemailed (review I1, concern 2): a batch mailed
// again at load keeps each alert's exclusions exactly, as full key ids
// stored in the batch body: f2, whose id shares its first 4 bytes (the
// note's short id) with a named signer, still gets the alert; f1, named,
// does not; and a note cut short ("and N more") changes nothing.
func TestBadReportExcludeRemailed(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	twin := kid(f.f2)
	twin[31] ^= 1 // f2's short id, another key
	for _, note := range []string{
		fmt.Sprintf("reported by %s; signers %s, %x; blame not established", short(f.m1), short(f.f1), twin[:4]),
		fmt.Sprintf("reported by %s; signers %s, %x, and 3 more; blame not established", short(f.m1), short(f.f1), twin[:4]),
	} {
		before := len(f.ruleAlerts(f.f2, proto.RuleBadWrap))
		f.s.mu.Lock()
		f.s.raiseKeyed(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Subject: kid(f.m1), Count: 1, Note: note},
			false, uint64(len(f.s.chainLeaves)), 0, [][32]byte{kid(f.f1), twin})
		i := uint64(len(f.s.chainLeaves))
		f.s.alertBatch()
		f.s.post = nil // the crash: no mail sent
		f.s.mu.Unlock()
		b, err := f.s.st.AlertBatch(i)
		if err != nil {
			t.Fatal(err)
		}
		ab, err := proto.UnmarshalAlertBatch(b)
		if err != nil || len(ab.Exclude) != 1 || !slices.Equal(ab.Exclude[0], [][32]byte{kid(f.f1), twin}) {
			t.Fatalf("the batch's exclusions: %x %v", ab.Exclude, err)
		}
		f.reopen()
		if as := f.ruleAlerts(f.f2, proto.RuleBadWrap); len(as) != before+1 || as[len(as)-1].Note != note {
			t.Fatalf("f2 after the re-mail (note %q): %+v", note, as)
		}
		if as := f.ruleAlerts(f.f1, proto.RuleBadWrap); len(as) != 0 {
			t.Fatalf("f1, named, got the re-mailed alert: %+v", as)
		}
	}
}

// TestFalseBadReport (Review Focus 5): a malicious member, m2, reports a
// good wrap of an attempt in progress. One alert names m2 and the signer
// and says blame is not established. The attempt is not abandoned, its
// wraps are kept, the group's grant still opens for m1, and m2's own
// access is unchanged.
func TestFalseBadReport(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	f.holdWraps(gk, f.m1, f.m2)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.addMember(f.m3, "m3", "ops")
	f.groupMembers(oncall, []*identity.Identity{f.m3}, nil)
	f.groupMembers(oncall, nil, []*identity.Identity{f.m3}) // re-keys to 1
	k1 := PutGroupKeyForTest(t, f.s, oncall, 1, false)
	f.holdWraps(k1, f.m1, f.m2)
	wraps := f.s.st.GroupWrapCount(oncall, 1)
	f.ok(f.sess(f.m2), proto.TypeReportBad, reportBody(f.m2, proto.BadReport{What: proto.BadWrap, Group: oncall, Rekey: 1,
		Signers: [][32]byte{k1.Generator}, Note: "my wrap does not open"}))
	f.s.Tick()
	as := f.ruleAlerts(f.f1, proto.RuleBadWrap)
	want := fmt.Sprintf("reported by %s; signers %x; blame not established", short(f.m2), k1.Generator[:4])
	if len(as) != 1 || as[0].Subject != kid(f.m2) || as[0].Note != want {
		t.Fatalf("alerts: %+v, want one noting %q", as, want)
	}
	rec, err := f.s.st.GroupKey(oncall, 1)
	if err != nil || rec.KeyHash != k1.Hash() || rec.Complete {
		t.Fatalf("the attempt: %+v %v", rec, err)
	}
	if n := f.s.st.GroupWrapCount(oncall, 1); n != wraps {
		t.Fatalf("%d wraps, %d before the report", n, wraps)
	}
	for _, m := range []*identity.Identity{f.m1, f.m2} {
		if _, perr := f.fetchW(m, id); perr != nil {
			t.Fatalf("%s's FetchW after the report: %v", short(m), perr)
		}
	}
	if !f.s.cur.InGroup(oncall, kid(f.m2)) {
		t.Fatal("the reporter left the group")
	}
}

// TestBadReportNoteFits: a report naming the most signers gets a note
// within proto.MaxAlertNote that still says blame is not established and
// counts the signers left out.
func TestBadReportNoteFits(t *testing.T) {
	var signers [][32]byte
	for i := range proto.MaxBadSigners {
		signers = append(signers, [32]byte{byte(i + 1)})
	}
	n := badReportNote([32]byte{0xaa}, signers)
	if len(n) > proto.MaxAlertNote || !strings.HasPrefix(n, "reported by aa000000; signers 01000000, ") ||
		!strings.HasSuffix(n, " more; blame not established") {
		t.Fatalf("note %q (%d bytes)", n, len(n))
	}
	shown := strings.Count(n, ", ") // ids after the first, and the "and N more"
	if !strings.Contains(n, fmt.Sprintf("and %d more", proto.MaxBadSigners-shown)) {
		t.Fatalf("note %q does not count the rest", n)
	}
}

// TestBadWrapSigners (review I2): the makers of a reported wrap are the
// key's generator and the wrapper of the reporter's own wrap. m2 made the
// key and m1 wrapped it to m2, so m2's report may name m2 and m1, not f1;
// a member holding no wrap of the key cannot report one.
func TestBadWrapSigners(t *testing.T) {
	f, _, _ := groupFx(t, 1, false)
	sk, p := f.newKey(f.m2, oncall)
	k := p.Key()
	if err := f.s.st.PutGroupKey(oncall, store.GroupKeyRec{Rekey: 0, KeyHash: k.Hash(), Signed: sk.Marshal(), Generator: kid(f.m2),
		Started: f.clk.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	w, err := groupkey.NewWrap(p, f.m1, f.m2.Public()) // m1 wraps the key to m2
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.st.PutGroupWraps(oncall, 0, k.Hash(), map[[32]byte][]byte{kid(f.m2): w.Marshal()}); err != nil {
		t.Fatal(err)
	}
	report := func(signers ...[32]byte) []byte {
		return reportBody(f.m2, proto.BadReport{What: proto.BadWrap, Group: oncall, Rekey: 0, Signers: signers})
	}
	f.ok(f.sess(f.m2), proto.TypeReportBad, report(kid(f.m1)))            // the wrapper
	f.ok(f.sess(f.m2), proto.TypeReportBad, report(kid(f.m2), kid(f.m1))) // the generator and the wrapper
	f.refused(f.sess(f.m2), proto.TypeReportBad, report(kid(f.m1), kid(f.f1)), proto.CodeRefused)
	f.refused(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, proto.BadReport{What: proto.BadWrap, Group: oncall, Rekey: 0,
		Signers: [][32]byte{kid(f.m2)}}), proto.CodeRefused) // m1 holds no wrap
}
