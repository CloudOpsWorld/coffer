package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Re-share jobs on the server (Task 7; P2-6, P2-9, P2-13, P2-14). The
// test clients act as the agents: they list their jobs, send sub-shares
// built with items.NewSubShares, fetch the frozen senders' sub-shares and
// post the records items.DeriveShare makes.

var rsItem = [16]byte{0x7e}

// scopeAdminEntry adds (add) or removes id as an admin of scope, signed by
// the two team admins.
func (f *fx) scopeAdminEntry(id *identity.Identity, scope string, add bool) teamlog.Entry {
	kind := teamlog.KindScopeAdminRemove
	if add {
		kind = teamlog.KindScopeAdminAdd
	}
	return mkEntry(kind, teamlog.ScopeAdminChange{Header: f.header(), Scope: scope, Key: kid(id)}.Marshal(), f.f1, f.f2)
}

func (f *fx) scopeAdmin(id *identity.Identity, scope string, add bool) {
	f.t.Helper()
	f.apply(f.scopeAdminEntry(id, scope, add))
}

// jobs is id's ReshareJobs.
func (f *fx) jobs(id *identity.Identity) proto.JobList {
	f.t.Helper()
	l, err := proto.UnmarshalJobList(f.ok(f.sess(id), proto.TypeReshareJobs, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

// rsJob is a decoded job.
type rsJob struct {
	proto.Job
	from, to items.ShareDef
}

// jobFor is id's job for item (ok false: none listed).
func (f *fx) jobFor(id *identity.Identity, item [16]byte) (rsJob, bool) {
	f.t.Helper()
	for _, j := range f.jobs(id).Jobs {
		from, err := items.UnmarshalShareDef(j.From)
		if err != nil {
			f.t.Fatal(err)
		}
		to, err := items.UnmarshalShareDef(j.To)
		if err != nil {
			f.t.Fatal(err)
		}
		if to.ItemID == item {
			return rsJob{j, from, to}, true
		}
	}
	return rsJob{}, false
}

func (f *fx) mustJob(id *identity.Identity, item [16]byte) rsJob {
	f.t.Helper()
	j, ok := f.jobFor(id, item)
	if !ok {
		f.t.Fatalf("no job for %x", kid(id))
	}
	return j
}

// recipients is every member's public keys, by key id (the agent's map
// from the verified state).
func (f *fx) recipients() map[[32]byte]identity.Public {
	out := make(map[[32]byte]identity.Public)
	for id, m := range f.s.cur.Members {
		out[id] = m.Public
	}
	return out
}

// subShareBody is id's PostSubShares of job j of ver, from its record rec
// of the from epoch.
func (f *fx) subShareBody(id *identity.Identity, ver items.Built, j rsJob, rec items.ShareRecord) []byte {
	f.t.Helper()
	if err := items.CheckJob(f.s.cur, ver.Version, items.VersionHash(ver.Signed), j.from, j.to); err != nil {
		f.t.Fatalf("CheckJob: %v", err)
	}
	subs, err := items.NewSubShares(ver.Version, j.from, rec, j.to, id, f.recipients())
	if err != nil {
		f.t.Fatal(err)
	}
	var l proto.SubShareList
	for _, s := range subs {
		l.Signed = append(l.Signed, s.Marshal())
	}
	return l.Marshal()
}

// myRecord is id's record of the current complete epoch (GetShare).
func (f *fx) myRecord(id *identity.Identity, item [16]byte) (items.ShareDef, items.ShareRecord) {
	f.t.Helper()
	ms, perr := f.getShare(id, item)
	if perr != nil {
		f.t.Fatalf("get share of %x: %v", kid(id), perr)
	}
	def, err := items.UnmarshalShareDef(ms.Def)
	if err != nil {
		f.t.Fatal(err)
	}
	sr, err := wire.UnmarshalSigned(ms.Share)
	if err != nil {
		f.t.Fatal(err)
	}
	rec, err := items.UnmarshalShareRecord(sr.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return def, rec
}

// send has id send its sub-shares for its job of ver.
func (f *fx) send(id *identity.Identity, ver items.Built) []byte {
	f.t.Helper()
	j := f.mustJob(id, ver.Version.ItemID)
	if !j.MustSend {
		f.t.Fatalf("%x has no sub-shares to send", kid(id))
	}
	_, rec := f.myRecord(id, ver.Version.ItemID)
	body := f.subShareBody(id, ver, j, rec)
	f.ok(f.sess(id), proto.TypePostSubShares, body)
	return body
}

// derived is id's record of job j of ver, derived from the frozen
// senders' sub-shares the server serves it.
func (f *fx) derived(id *identity.Identity, ver items.Built, j rsJob) wire.Signed {
	f.t.Helper()
	resp := f.ok(f.sess(id), proto.TypeGetSubShares, proto.GetSubShares{ItemID: j.to.ItemID, V: j.to.V, Epoch: j.to.Epoch}.Marshal())
	l, err := proto.UnmarshalSubShareList(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	var subs []items.SubShare
	for _, b := range l.Signed {
		sg, err := wire.UnmarshalSigned(b)
		if err != nil {
			f.t.Fatal(err)
		}
		sub, err := items.VerifySubShare(testTeam, sg, j.from, j.to, f.s.cur.Members[sg.Signer].Public.Sign)
		if err != nil {
			f.t.Fatal(err)
		}
		if !slices.Contains(j.Senders, sub.Sender) {
			f.t.Fatalf("a sub-share of %x, who is not a frozen sender", sub.Sender)
		}
		subs = append(subs, sub)
	}
	rec, err := items.DeriveShare(ver.Version, j.from, j.to, subs, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return rec
}

func shareBody(s wire.Signed) []byte { return proto.Blob{Data: s.Marshal()}.Marshal() }

// derive has id derive and post its record for its job of ver.
func (f *fx) derive(id *identity.Identity, ver items.Built) {
	f.t.Helper()
	j := f.mustJob(id, ver.Version.ItemID)
	if !j.MustDerive {
		f.t.Fatalf("%x has nothing to derive", kid(id))
	}
	f.ok(f.sess(id), proto.TypePostShare, shareBody(f.derived(id, ver, j)))
}

// everyone is every identity of the fixture that is a member now.
func (f *fx) everyone() []*identity.Identity {
	var out []*identity.Identity
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1, f.m2, f.m3, f.m4()} {
		if f.s.isMember(kid(id)) {
			out = append(out, id)
		}
	}
	return out
}

// runJob runs item's job: every listed sender sends (until the senders
// are frozen), then every listed holder derives.
func (f *fx) runJob(ver items.Built) {
	f.t.Helper()
	for _, id := range f.everyone() {
		if j, ok := f.jobFor(id, ver.Version.ItemID); ok && j.MustSend {
			f.send(id, ver)
		}
	}
	for _, id := range f.everyone() {
		if j, ok := f.jobFor(id, ver.Version.ItemID); ok && j.MustDerive {
			f.derive(id, ver)
		}
	}
	for _, id := range f.everyone() {
		if _, ok := f.jobFor(id, ver.Version.ItemID); ok {
			f.t.Fatalf("%x still has a job", kid(id))
		}
	}
}

// k2Admins3: scope ops with admins f1, f2 and m1, policy k 2, and version
// 1 of rsItem.
func k2Admins3(t *testing.T) (*fx, items.Built) {
	t.Helper()
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.setPolicy("ops", items.TierStandard, 2)
	return f, f.putItem(rsItem, "ops", items.TierStandard)
}

func ids32(ids ...*identity.Identity) [][32]byte {
	out := make([][32]byte, len(ids))
	for i, id := range ids {
		out[i] = kid(id)
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// checkEpoch: GetShare gives each holder its own record of epoch, which
// verifies against the def (signed by the holder) and opens; nobody else
// gets one.
func (f *fx) checkEpoch(ver items.Built, epoch uint32, holders, others []*identity.Identity) items.ShareDef {
	f.t.Helper()
	var def items.ShareDef
	for _, id := range holders {
		ms, perr := f.getShare(id, ver.Version.ItemID)
		if perr != nil || ms.Epoch != epoch {
			f.t.Fatalf("%x: epoch %d, %v", kid(id), ms.Epoch, perr)
		}
		d, err := items.UnmarshalShareDef(ms.Def)
		if err != nil || d.Epoch != epoch {
			f.t.Fatalf("def of epoch %d: %v", d.Epoch, err)
		}
		def = d
		sr, _ := wire.UnmarshalSigned(ms.Share)
		rec, err := items.VerifyShareRecord(testTeam, sr, d, id.Public().Sign, kid(f.f1))
		if err != nil || rec.Holder != kid(id) {
			f.t.Fatalf("%x: record %v", kid(id), err)
		}
		if _, err := items.ShareOf(ver.Version, d, rec, id); err != nil {
			f.t.Fatalf("%x: own share does not open: %v", kid(id), err)
		}
	}
	for _, id := range others {
		if _, perr := f.getShare(id, ver.Version.ItemID); perr == nil || perr.Code != proto.CodeNotFound {
			f.t.Fatalf("%x got a share: %v", kid(id), perr)
		}
	}
	return def
}

// approveOn is approver's approval of request rid by grantee on epoch def
// of ver, with approver's record rec of it.
func (f *fx) approveOn(ver items.Built, def items.ShareDef, rec items.ShareRecord, approver, grantee *identity.Identity, rid [16]byte) ([]byte, [16]byte) {
	f.t.Helper()
	app := items.Approval{RequestID: rid, NotBefore: f.clk.Now().Add(-time.Minute).Unix(), NotAfter: f.clk.Now().Add(time.Hour).Unix(), Rights: items.RightsUse}
	s, err := items.Approve(ver.Version, def, rec, approver, grantee.Public(), app)
	if err != nil {
		f.t.Fatal(err)
	}
	a, _ := items.UnmarshalApproval(s.Body)
	return proto.Reasoned{Signed: s.Marshal()}.Marshal(), a.GrantID
}

// TestReshareAddAdmin: k 2 with 3 admins; adding a 4th starts epoch 1.
// Two old holders must send; after two posts the senders are frozen and a
// third post is refused; all four derive and post; the epoch completes
// and GetShare serves epoch 1. Then (controller ruling on grants across a
// re-share): the complete epoch-0 grant still releases W, checked against
// epoch 0's kept def, until it is revoked; the pending epoch-0 grant is
// gone; a new approval of epoch 0 is refused (CodeEpochChanged); and
// approvals of epoch 1 make a grant that releases W and names the frozen
// senders.
func TestReshareAddAdmin(t *testing.T) {
	f, ver := k2Admins3(t)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	// A complete grant of epoch 0, and a pending one.
	rid := f.storeRequest(f.m2, rsItem)
	a, aenv, oldID := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv))
	if _, perr := f.fetchW(f.m2, oldID); perr != nil {
		t.Fatal(perr)
	}
	p, penv, pendingID := f.mkApprovalFor(ver, f.f1, f.m2, f.storeRequest(f.m2, rsItem), nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(p, penv))

	if l := f.jobs(f.f1); len(l.Jobs) != 0 {
		t.Fatalf("jobs before any change: %+v", l)
	}
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		j := f.mustJob(id, rsItem)
		if !j.MustSend || j.MustDerive || len(j.Senders) != 0 || j.from.Epoch != 0 || j.to.Epoch != 1 || j.from.K != 2 || len(j.to.Holders) != 4 {
			t.Fatalf("old holder's job %+v", j)
		}
	}
	if _, ok := f.jobFor(f.m3, rsItem); ok {
		t.Fatal("the new holder has a job before the senders are frozen")
	}
	f.send(f.f1, ver)
	if j := f.mustJob(f.m1, rsItem); !j.MustSend {
		t.Fatal("one post froze the senders")
	}
	f.send(f.f2, ver)
	// Frozen: the third old holder is refused and has nothing to send.
	j := f.mustJob(f.m1, rsItem)
	if j.MustSend || !j.MustDerive || !reflect.DeepEqual(j.Senders, ids32(f.f1, f.f2)) {
		t.Fatalf("after two posts: %+v", j.Job)
	}
	_, rec := f.myRecord(f.m1, rsItem)
	f.refused(f.sess(f.m1), proto.TypePostSubShares, f.subShareBody(f.m1, ver, j, rec), proto.CodeConflict)
	// The epoch-0 approvals still work until the epoch completes.
	if _, perr := f.fetchW(f.m2, oldID); perr != nil {
		t.Fatal(perr)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1, f.m3} {
		f.derive(id, ver)
	}
	for _, id := range f.everyone() {
		if l := f.jobs(id); len(l.Jobs) != 0 {
			t.Fatalf("%x has jobs after completion", kid(id))
		}
	}
	def1 := f.checkEpoch(ver, 1, []*identity.Identity{f.f1, f.f2, f.m1, f.m3}, []*identity.Identity{f.m2})
	if def1.K != 2 || len(def1.Holders) != 4 {
		t.Fatalf("epoch 1 def %+v", def1)
	}
	// The pending epoch-0 grant is dropped at completion (obligation h).
	if _, err := f.s.st.Grant(pendingID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending epoch-0 grant kept: %v", err)
	}
	// An approval naming epoch 0 is refused.
	c, cenv, _ := f.mkApprovalFor(ver, f.f1, f.m2, f.storeRequest(f.m2, rsItem), nb, 0, items.RightsUse, time.Hour)
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(c, cenv), proto.CodeEpochChanged)
	// The complete epoch-0 grant still releases W after epoch 1 completed.
	if _, perr := f.fetchW(f.m2, oldID); perr != nil {
		t.Fatalf("complete epoch-0 grant after the re-share: %v", perr)
	}
	if v, perr := f.getGrant(f.m2, oldID); perr != nil || !v.Complete || v.Need != 2 || len(v.Senders) != 0 {
		t.Fatalf("epoch-0 grant view %+v %v", v, perr)
	}
	// Approvals of epoch 1 make a grant that releases W and names the
	// frozen senders (PF-4).
	rid1 := f.storeRequest(f.m2, rsItem)
	var gid [16]byte
	for _, id := range []*identity.Identity{f.m3, f.m1} {
		d, r := f.myRecord(id, rsItem)
		var body []byte
		body, gid = f.approveOn(ver, d, r, id, f.m2, rid1)
		f.ok(f.sess(id), proto.TypePostApproval, body)
	}
	if _, perr := f.fetchW(f.m2, gid); perr != nil {
		t.Fatalf("epoch 1 grant: %v", perr)
	}
	v, perr := f.getGrant(f.m2, gid)
	if perr != nil || !v.Complete || v.Need != 2 || !reflect.DeepEqual(v.Senders, ids32(f.f1, f.f2)) {
		t.Fatalf("grant view %+v %v", v, perr)
	}
	// Revoking still ends the complete epoch-0 grant.
	f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: oldID}.Marshal())
	_, perr = f.fetchW(f.m2, oldID)
	f.wantCode(perr, proto.CodeRevoked, "fetch of a revoked epoch-0 grant")
	// Old epochs' shares are gone from the store (obligation c).
	if stored, err := f.s.st.GetVersion(rsItem, 1); err != nil || len(stored.Shares) != 0 {
		t.Fatalf("epoch-0 records kept: %d %v", len(stored.Shares), err)
	}
}

// TestReshareRaiseK: raising k from 1 to 2 starts a job whose from epoch
// has K 1: one sender is frozen, and the new def has K 2.
func TestReshareRaiseK(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	ver := f.putItem(rsItem, "ops", items.TierStandard)
	if ver.Def.K != 1 {
		t.Fatalf("K %d", ver.Def.K)
	}
	f.setPolicy("ops", items.TierStandard, 2)
	j := f.mustJob(f.m1, rsItem)
	if j.from.K != 1 || j.to.K != 2 || !j.MustSend {
		t.Fatalf("job %+v", j.Job)
	}
	f.send(f.m1, ver)
	j = f.mustJob(f.f1, rsItem)
	if j.MustSend || !j.MustDerive || !reflect.DeepEqual(j.Senders, ids32(f.m1)) {
		t.Fatalf("after one post (K_old 1): %+v", j.Job)
	}
	f.runJob(ver)
	if def := f.checkEpoch(ver, 1, []*identity.Identity{f.f1, f.f2, f.m1}, nil); def.K != 2 {
		t.Fatalf("new K %d", def.K)
	}
}

// k2Admins4: scope ops with admins f1, f2, m1 and m2, policy k 2, and
// version 1 of rsItem.
func k2Admins4(t *testing.T) (*fx, items.Built) {
	t.Helper()
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.scopeAdmin(f.m2, "ops", true)
	f.setPolicy("ops", items.TierStandard, 2)
	return f, f.putItem(rsItem, "ops", items.TierStandard)
}

// TestReshareRemoveAdmin: a removed admin gets no job (it neither sends,
// not being an admin, nor derives, not being a new holder), and its
// epoch-0 record is gone once the epoch completes.
func TestReshareRemoveAdmin(t *testing.T) {
	f, ver := k2Admins4(t)
	f.scopeAdmin(f.m2, "ops", false)
	if _, ok := f.jobFor(f.m2, rsItem); ok {
		t.Fatal("the removed admin has a job")
	}
	j := f.mustJob(f.f1, rsItem)
	if len(j.from.Holders) != 4 || len(j.to.Holders) != 3 {
		t.Fatalf("job %+v", j.Job)
	}
	for _, h := range j.to.Holders {
		if h.Key == kid(f.m2) {
			t.Fatal("the removed admin is a new holder")
		}
	}
	f.runJob(ver)
	f.checkEpoch(ver, 1, []*identity.Identity{f.f1, f.f2, f.m1}, []*identity.Identity{f.m2})
	if _, _, err := f.s.st.ShareRecord(rsItem, 1, 0, kid(f.m2)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the removed admin's epoch-0 record: %v", err)
	}
	if stored, err := f.s.st.GetVersion(rsItem, 1); err != nil || len(stored.Shares) != 0 {
		t.Fatalf("epoch-0 records kept: %d %v", len(stored.Shares), err)
	}
}

// TestReshareSupersede: a change of the admin set in the middle of a job
// abandons its epoch; the next job has a higher epoch, and the old
// epoch's sub-shares are neither served nor accepted.
func TestReshareSupersede(t *testing.T) {
	f, ver := k2Admins3(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m2, "ops", true)
	old := f.mustJob(f.f1, rsItem)
	body1 := f.send(f.f1, ver)
	f.send(f.f2, ver)
	if j := f.mustJob(f.m2, rsItem); !j.MustDerive {
		t.Fatal("not frozen")
	}
	f.scopeAdmin(f.m3, "ops", true)
	j := f.mustJob(f.f1, rsItem)
	if j.to.Epoch <= old.to.Epoch || len(j.to.Holders) != 5 || !j.MustSend || len(j.Senders) != 0 {
		t.Fatalf("superseding job %+v (old epoch %d)", j.Job, old.to.Epoch)
	}
	if e, _, ok := f.s.st.InProgress(rsItem, 1); !ok || e != j.to.Epoch {
		t.Fatalf("in progress %d %v", e, ok)
	}
	get := proto.GetSubShares{ItemID: rsItem, V: 1, Epoch: old.to.Epoch}.Marshal()
	f.refused(f.sess(f.m2), proto.TypeGetSubShares, get, proto.CodeNotFound)
	f.refused(f.sess(f.f1), proto.TypePostSubShares, body1, proto.CodeNotFound)
	if got, err := f.s.st.SubSharesFor(rsItem, 1, old.to.Epoch, kid(f.m2)); err == nil || got != nil {
		t.Fatal("the old epoch's sub-shares are still stored")
	}
	f.runJob(ver)
	f.checkEpoch(ver, j.to.Epoch, []*identity.Identity{f.f1, f.f2, f.m1, f.m2, f.m3}, nil)
}

// k3Admins4: scope ops with admins f1, f2, m1 and m2 and policy k 3 (the
// most the 4 admins allow), with version 1 of rsItem.
func k3Admins4(t *testing.T) (*fx, items.Built) {
	t.Helper()
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.scopeAdmin(f.m2, "ops", true)
	f.setPolicy("ops", items.TierStandard, 3)
	return f, f.putItem(rsItem, "ops", items.TierStandard)
}

// TestReshareGate (P2-9): holders {f1, f2, m1, m2} with K 3; m3 and m4
// become admins, then removing m1 leaves 3 holders who are admins
// (accepted) and removing m2 would leave 2 (CodeReshareFirst, not
// retryable), though teamlog accepts it (5 admins remain for k 3). Once
// the re-share completes, removing m2 is accepted.
func TestReshareGate(t *testing.T) {
	f, ver := k3Admins4(t)
	f.addMember(f.m3, "m3", "ops")
	f.addMember(f.m4(), "m4", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	f.scopeAdmin(f.m4(), "ops", true)
	f.scopeAdmin(f.m1, "ops", false)
	e := f.scopeAdminEntry(f.m2, "ops", false)
	if _, err := teamlog.Apply(f.st, e); err != nil {
		t.Fatalf("teamlog refuses the removal itself: %v", err)
	}
	perr := f.refused(f.sess(f.f1), proto.TypeAppendLog, e.Marshal(), proto.CodeReshareFirst)
	if perr.Retryable() {
		t.Fatal("CodeReshareFirst is retryable")
	}
	if !f.s.isAdminOf(kid(f.m2), "ops") {
		t.Fatal("the refused removal was applied")
	}
	f.runJob(ver)
	f.checkEpoch(ver, f.mustNoJobEpoch(rsItem), []*identity.Identity{f.f1, f.f2, f.m2, f.m3, f.m4()}, []*identity.Identity{f.m1})
	f.scopeAdmin(f.m2, "ops", false)
}

// TestReshareGateFailsClosed (final review, T7 m-2): an item the job
// index could not read (its current version unreadable) is not skipped by
// the gate: the gate reads it again, and refuses the entry when it still
// cannot (fail closed, §58), where skipping it would let the removal
// strand the version.
func TestReshareGateFailsClosed(t *testing.T) {
	f, _ := k3Admins4(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	f.scopeAdmin(f.m1, "ops", false)
	// Holders {f1, f2, m1, m2}, K 3: f1, f2 and m2 are still admins.
	// Removing m2 would leave 2 < K. The version file goes bad, and the
	// index loses the item (as a failed indexItem at load leaves it).
	path := filepath.Join(f.dir, "items", hex.EncodeToString(rsItem[:]), fmt.Sprintf("%020d", 1))
	if err := os.WriteFile(path, []byte("not a version"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.s.mu.Lock()
	delete(f.s.idx, rsItem)
	f.s.mu.Unlock()
	e := f.scopeAdminEntry(f.m2, "ops", false)
	if _, err := teamlog.Apply(f.st, e); err != nil {
		t.Fatalf("teamlog refuses the removal itself: %v", err)
	}
	f.refused(f.sess(f.f1), proto.TypeAppendLog, e.Marshal(), proto.CodeInternal)
	if !f.s.isAdminOf(kid(f.m2), "ops") {
		t.Fatal("the removal was applied with an item the gate could not read")
	}
}

// mustNoJobEpoch is item's current complete epoch, with no job left.
func (f *fx) mustNoJobEpoch(item [16]byte) uint32 {
	f.t.Helper()
	if _, _, ok := f.s.st.InProgress(item, 1); ok {
		f.t.Fatal("a job is in progress")
	}
	e, err := f.s.st.ShareEpoch(item, 1)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// TestReshareGateKeepsK (PF-1 on the server): 2 team admins and 2 scope
// admins with k 3. The first removal leaves the tier stuck and keeps 3
// holders (the gate accepts it); the second is refused by teamlog
// (CodeRefused), not by the gate.
func TestReshareGateKeepsK(t *testing.T) {
	f, _ := k3Admins4(t)
	f.scopeAdmin(f.m1, "ops", false)
	if f.s.cur.Approvable("ops", uint8(items.TierStandard)) {
		t.Fatal("not stuck")
	}
	f.refused(f.sess(f.f1), proto.TypeAppendLog, f.scopeAdminEntry(f.m2, "ops", false).Marshal(), proto.CodeRefused)
}

// TestReshareRefusals: sub-shares from a sender who is not a from holder
// or no longer an admin, a list missing a recipient, a record whose
// senders hash differs, and records signed by someone else are refused,
// and none of them is stored.
func TestReshareRefusals(t *testing.T) {
	f, ver := k2Admins4(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	f.scopeAdmin(f.m2, "ops", false)
	j := f.mustJob(f.f1, rsItem)
	_, recF1 := f.myRecord(f.f1, rsItem)
	good := f.subShareBody(f.f1, ver, j, recF1)

	// m3 is a new admin, not a holder of epoch 0.
	f.refused(f.sess(f.m3), proto.TypePostSubShares, good, proto.CodeRefused)
	// m2 holds epoch 0 but is no longer an admin (P2-14).
	f.refused(f.sess(f.m2), proto.TypePostSubShares, f.subShareBody(f.m2, ver, j, recFor(ver, f.m2)), proto.CodeNotAdmin)
	// A list missing a recipient, and one naming a recipient twice.
	l, _ := proto.UnmarshalSubShareList(good)
	short := proto.SubShareList{Signed: l.Signed[:len(l.Signed)-1]}.Marshal()
	f.refused(f.sess(f.f1), proto.TypePostSubShares, short, proto.CodeRefused)
	dup := proto.SubShareList{Signed: append(slices.Clone(l.Signed[:len(l.Signed)-1]), l.Signed[0])}.Marshal()
	f.refused(f.sess(f.f1), proto.TypePostSubShares, dup, proto.CodeRefused)
	// Another sender's list.
	f.refused(f.sess(f.f2), proto.TypePostSubShares, good, proto.CodeRefused)
	if got := f.s.st.SubShareSenders(rsItem, 1, j.to.Epoch); len(got) != 0 {
		t.Fatalf("refused sub-shares stored: %x", got)
	}

	f.ok(f.sess(f.f1), proto.TypePostSubShares, good)
	f.ok(f.sess(f.f1), proto.TypePostSubShares, good) // the same bytes again
	f.send(f.f2, ver)
	jm3 := f.mustJob(f.m3, rsItem)
	rec := f.derived(f.m3, ver, jm3)
	body, _ := items.UnmarshalShareRecord(rec.Body)

	// A record whose senders hash differs (re-signed by its holder).
	other := body
	other.Senders = items.SendersHash(ids32(f.f1, f.m1))
	f.refused(f.sess(f.m3), proto.TypePostShare, shareBody(wire.Sign(f.m3.Sign, items.DomainShare, other.Marshal())), proto.CodeRefused)
	// m3's record posted by f1, and m3's record body signed by f1.
	f.refused(f.sess(f.f1), proto.TypePostShare, shareBody(rec), proto.CodeRefused)
	f.refused(f.sess(f.m3), proto.TypePostShare, shareBody(wire.Sign(f.f1.Sign, items.DomainShare, body.Marshal())), proto.CodeRefused)
	if got := f.s.st.EpochHolders(rsItem, 1, j.to.Epoch); len(got) != 0 {
		t.Fatalf("refused records stored: %x", got)
	}
	f.ok(f.sess(f.m3), proto.TypePostShare, shareBody(rec))
	f.ok(f.sess(f.m3), proto.TypePostShare, shareBody(rec)) // the same bytes again
	f.refused(f.sess(f.m3), proto.TypePostShare, shareBody(f.derived(f.m3, ver, jm3)), proto.CodeConflict)
	// The removed admin cannot fetch the sub-shares.
	f.refused(f.sess(f.m2), proto.TypeGetSubShares, proto.GetSubShares{ItemID: rsItem, V: 1, Epoch: j.to.Epoch}.Marshal(), proto.CodeNotFound)
}

// TestReshareRestart: the server restarts after the senders are frozen
// (a kill point right after FreezeSenders) and again with records posted;
// the same frozen senders are served and completion works. A kill point
// after the last record is stored, before completion, completes the epoch
// at the next start.
func TestReshareRestart(t *testing.T) {
	f, ver := k2Admins3(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	f.send(f.f1, ver)
	reshareHook = func(point string) error {
		if point == "frozen" {
			return errors.New("killed")
		}
		return nil
	}
	t.Cleanup(func() { reshareHook = nil })
	j := f.mustJob(f.f2, rsItem)
	_, rec := f.myRecord(f.f2, rsItem)
	f.refused(f.sess(f.f2), proto.TypePostSubShares, f.subShareBody(f.f2, ver, j, rec), proto.CodeInternal)
	reshareHook = nil
	f.reopen()
	want := ids32(f.f1, f.f2)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1, f.m3} {
		if j := f.mustJob(id, rsItem); j.MustSend || !j.MustDerive || !reflect.DeepEqual(j.Senders, want) {
			t.Fatalf("%x after restart: %+v", kid(id), j.Job)
		}
	}
	f.derive(f.f1, ver)
	f.derive(f.f2, ver)
	f.reopen()
	f.derive(f.m1, ver)
	reshareHook = func(point string) error {
		if point == "share-stored" {
			return errors.New("killed")
		}
		return nil
	}
	jm3 := f.mustJob(f.m3, rsItem)
	f.refused(f.sess(f.m3), proto.TypePostShare, shareBody(f.derived(f.m3, ver, jm3)), proto.CodeInternal)
	reshareHook = nil
	if _, _, ok := f.s.st.InProgress(rsItem, 1); !ok {
		t.Fatal("completed despite the kill point")
	}
	f.reopen()
	f.checkEpoch(ver, 1, []*identity.Identity{f.f1, f.f2, f.m1, f.m3}, []*identity.Identity{f.m2})
}

// TestNewVersionCancelsJob: PutVersion of v 2 makes the job of v 1
// disappear (its epoch is abandoned) and drops v 1's pending grants
// (obligation h).
func TestNewVersionCancelsJob(t *testing.T) {
	f, ver := k2Admins3(t)
	p, penv, pendingID := f.mkApprovalFor(ver, f.f1, f.m2, f.storeRequest(f.m2, rsItem), f.clk.Now().Add(-time.Minute).Unix(),
		0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(p, penv))
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	f.send(f.f1, ver)
	v2 := f.newVersion(rsItem, "ops", 2, items.TierStandard, []byte("v2"), f.f1)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(v2, nil))
	for _, id := range f.everyone() {
		if l := f.jobs(id); len(l.Jobs) != 0 {
			t.Fatalf("%x still has a job: %+v", kid(id), l)
		}
	}
	if _, _, ok := f.s.st.InProgress(rsItem, 1); ok {
		t.Fatal("the job of v 1 is still in progress")
	}
	if _, err := f.s.st.Grant(pendingID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending grant of v 1 kept: %v", err)
	}
	if ms, perr := f.getShare(f.m3, rsItem); perr != nil || ms.Epoch != 0 {
		t.Fatalf("v 2 share: %+v %v", ms, perr)
	}
}

// TestReshareJobsFrame (obligation d): the job list stops before its
// frame is full, at most MaxJobs, and says More; the agent gets the rest
// once it has done the first ones. The list of the largest jobs at the
// real frame size decodes.
func TestReshareJobsFrame(t *testing.T) {
	big := proto.Job{From: make([]byte, items.MaxShareDef), To: make([]byte, items.MaxShareDef), MustSend: true}
	for i := range items.MaxShares {
		big.Senders = append(big.Senders, [32]byte{byte(i >> 8), byte(i)})
	}
	small := proto.Job{From: []byte("f"), To: []byte("t"), MustSend: true}
	for _, c := range []struct {
		name  string
		job   proto.Job
		n     int
		count int
		more  bool
	}{
		{"largest jobs", big, proto.MaxJobs, (proto.MaxFrame - proto.JobListOverhead) / big.Size(), true},
		{"small jobs", small, proto.MaxJobs + 10, proto.MaxJobs, true},
		{"few jobs", small, 3, 3, false},
	} {
		jobs := make([]proto.Job, c.n)
		for i := range jobs {
			jobs[i] = c.job
		}
		l := pageJobs(jobs, proto.MaxFrame)
		b := l.Marshal()
		if len(l.Jobs) != c.count || l.More != c.more || len(b) > proto.MaxFrame {
			t.Fatalf("%s: %d jobs, More %v, %d bytes", c.name, len(l.Jobs), l.More, len(b))
		}
		if _, err := proto.UnmarshalJobList(b); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}

	// On the server, with a budget for one job: two items' jobs come one
	// at a time.
	f, ver := k2Admins3(t)
	ver2 := f.putItem([16]byte{0x7f}, "ops", items.TierStandard)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	l := f.jobs(f.f1)
	if len(l.Jobs) != 2 || l.More {
		t.Fatalf("full budget: %d jobs, More %v", len(l.Jobs), l.More)
	}
	jobBudget = proto.JobListOverhead + l.Jobs[0].Size()
	t.Cleanup(func() { jobBudget = proto.MaxFrame })
	if l := f.jobs(f.f1); len(l.Jobs) != 1 || !l.More {
		t.Fatalf("budget of one job: %d jobs, More %v", len(l.Jobs), l.More)
	}
	f.send(f.f1, ver)
	if l := f.jobs(f.f1); len(l.Jobs) != 1 || l.More {
		t.Fatalf("after the first: %d jobs, More %v", len(l.Jobs), l.More)
	}
	f.send(f.f1, ver2)
}

// TestReshareItemErr (obligation g): the items errors of re-share checks
// map to explicit codes; a malformed body stays CodeMalformed.
func TestReshareItemErr(t *testing.T) {
	for err, code := range map[error]uint16{
		items.ErrBadVersion: proto.CodeRefused,
		items.ErrOpen:       proto.CodeRefused,
		fmt.Errorf("%w: %w", items.ErrBadVersion, items.ErrMalformed): proto.CodeMalformed,
		fmt.Errorf("%w: x", items.ErrNotAdmin):                        proto.CodeNotAdmin,
	} {
		if got := itemErr(err, false); got.Code != code {
			t.Errorf("%v: code %d, want %d", err, got.Code, code)
		}
	}
}

// TestReshareKeepsEditGrant (controller ruling, edit grants): a member's
// complete edit grant of epoch 0 still carries its one upload after epoch
// 1 completes, and is then spent.
func TestReshareKeepsEditGrant(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem(rsItem, "ops", items.TierStandard)
	_, g := f.approve(ver, f.f2, f.m2, 1, items.RightsEdit, time.Hour)
	f.scopeAdmin(f.m1, "ops", true)
	f.runJob(ver)
	if e := f.mustNoJobEpoch(rsItem); e != 1 {
		t.Fatalf("epoch %d", e)
	}
	v2 := f.newVersion(rsItem, "ops", 2, items.TierStandard, []byte("edited"), f.m2)
	f.ok(f.sess(f.m2), proto.TypePutVersion, f.putReq(v2, &g))
	if gr, err := f.s.st.Grant(g); err != nil || !gr.EditUsed {
		t.Fatalf("the upload did not spend the edit (%v)", err)
	}
	if cur := f.s.st.CurrentV(rsItem); cur != 2 {
		t.Fatalf("current version %d", cur)
	}
}

// TestGrantOfUnrecordedEpoch: approvals naming an epoch that never
// completed (here the one in progress) make no grant, whatever their
// signatures: there is no def on record to check them against.
func TestGrantOfUnrecordedEpoch(t *testing.T) {
	f, ver := k2Admins3(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	j := f.mustJob(f.f1, rsItem)
	rid := f.storeRequest(f.m2, rsItem)
	var apps []wire.Signed
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		honest, _, _ := f.mkApprovalFor(ver, id, f.m2, rid, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
		app, err := items.UnmarshalApproval(honest.Body)
		if err != nil {
			t.Fatal(err)
		}
		app.Epoch, app.K, app.DefHash = j.to.Epoch, j.to.K, j.to.Hash()
		apps = append(apps, wire.Sign(id.Sign, items.DomainApproval, app.Marshal()))
	}
	f.refused(f.sess(f.f1), proto.TypePostApproval, proto.Reasoned{Signed: apps[0].Marshal()}.Marshal(), proto.CodeEpochChanged)
	a, _ := items.UnmarshalApproval(apps[0].Body)
	for _, s := range apps {
		f.putGrant(s)
	}
	if _, perr := f.fetchW(f.m2, a.GrantID); perr == nil || perr.Code != proto.CodeNoGrant {
		t.Fatalf("grant of an epoch in progress: %v", perr)
	}
}

// TestListItemsBornK: ListItems reports the K of each current version's
// epoch 0. A version written at k 1 keeps BornK 1 after it is re-shared to
// K 2 (a re-share never changes a_v), after a restart too; a version
// written at k 2 has BornK 2; a version the job index lacks is 0
// (unknown), never a K.
func TestListItemsBornK(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	old := f.putItem(rsItem, "ops", items.TierStandard)
	f.setPolicy("ops", items.TierStandard, 2)
	f.runJob(old)
	if def := f.checkEpoch(old, 1, []*identity.Identity{f.f1, f.f2, f.m1}, nil); def.K != 2 {
		t.Fatalf("re-shared K %d", def.K)
	}
	born2 := [16]byte{0x7f}
	f.putItem(born2, "ops", items.TierStandard)
	list := func() map[[16]byte]uint8 {
		t.Helper()
		l, err := proto.UnmarshalItemList(f.ok(f.sess(f.f1), proto.TypeListItems, proto.ListItems{}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		out := map[[16]byte]uint8{}
		for _, it := range l.Items {
			out[it.ItemID] = it.BornK
		}
		return out
	}
	want := map[[16]byte]uint8{rsItem: 1, born2: 2}
	if got := list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("born K %v, want %v", got, want)
	}
	f.reopen()
	if got := list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a restart: born K %v, want %v", got, want)
	}
	f.s.mu.Lock()
	delete(f.s.idx, born2)
	f.s.mu.Unlock()
	if got := list(); got[born2] != 0 || got[rsItem] != 1 {
		t.Fatalf("an item missing from the index: born K %v, want 0 (unknown)", got)
	}
}

// TestReshareGateSkipsDeletedScope pins the §58 ruling on deleted scopes:
// a deleted scope's items get no re-share (DefFor has no admins for it),
// so the gate does not count them, and team-admin removals that strand
// such a version's epoch are accepted. Counting them would refuse every
// removal of a holder until the scope is re-created, a re-share no admin
// can start while it is deleted. Re-created, the scope's version is short
// of holders who are admins: no sender set can be frozen, and only a new
// version (team edit) recovers it, an availability loss only.
func TestReshareGateSkipsDeletedScope(t *testing.T) {
	f := newFx(t)
	f.team()
	teamAdmin := func(id *identity.Identity, add bool, signers ...*identity.Identity) {
		t.Helper()
		kind := teamlog.KindTeamAdminAdd
		if !add {
			kind = teamlog.KindTeamAdminRemove
		}
		f.apply(mkEntry(kind, teamlog.TeamAdminChange{Header: f.header(), Key: kid(id)}.Marshal(), signers...))
	}
	teamAdmin(f.m1, true, f.f1, f.f2)
	f.setPolicy("eng", items.TierStandard, 2) // eng: no members, admins f1, f2, m1
	ver := f.putItem(rsItem, "eng", items.TierStandard)
	if ver.Def.K != 2 || len(ver.Def.Holders) != 3 {
		t.Fatalf("def K %d, %d holders", ver.Def.K, len(ver.Def.Holders))
	}
	f.apply(mkEntry(teamlog.KindScopeDelete, teamlog.ScopeChange{Header: f.header(), Scope: "eng"}.Marshal(), f.f1, f.f2))
	if _, ok := f.jobFor(f.f1, rsItem); ok {
		t.Fatal("a re-share job for a deleted scope's item")
	}
	teamAdmin(f.m2, true, f.f1, f.f2)
	teamAdmin(f.m1, false, f.f1, f.f2) // holders who are admins: f1, f2
	teamAdmin(f.f2, false, f.f1, f.m2) // f1 only, below K 2: not refused
	// Re-created: admins f1 and m2, k 2 inherited (a stuck tier).
	f.apply(mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: f.header(), Scope: "eng"}.Marshal(), f.f1, f.m2))
	if p := f.s.cur.Policy("eng", uint8(items.TierStandard)); p.K != 2 {
		t.Fatalf("re-created eng's k %d", p.K)
	}
	f.s.mu.Lock()
	m := f.s.idx[rsItem]
	n := adminHolders(f.s.cur, "eng", m.def)
	f.s.mu.Unlock()
	if m.def.Epoch != 0 || n != 1 {
		t.Fatalf("epoch %d with %d holders who are admins, want epoch 0 with 1", m.def.Epoch, n)
	}
	// The only old holder who is an admin sends; K_old 2 senders never
	// come, so nothing is frozen and the new holder cannot derive.
	f.send(f.f1, ver)
	if j, ok := f.jobFor(f.m2, rsItem); ok && (len(j.Senders) != 0 || j.MustDerive) {
		t.Fatalf("job after the one possible sender: %+v", j.Job)
	}
	e, _, ok := f.s.st.InProgress(rsItem, 1)
	if !ok || f.s.st.Senders(rsItem, 1, e) != nil {
		t.Fatalf("epoch in progress %v (%d): senders frozen", ok, e)
	}
}
