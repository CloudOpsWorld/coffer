package server

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Threshold grants on the server (P2-5, P2-10, P2-11): pending grants
// collect approvals until they have the ones they need, the grantee is
// told once, and W is released only for a complete grant.

var k2Item = [16]byte{0x70}

// k2 is a team whose ops scope has three admins (f1, f2 and the scope
// admin m1) and standard policy k 2 (set through the log), with version 1
// of k2Item; m2 is the grantee of the tests.
func k2(t *testing.T) (*fx, items.Built) {
	t.Helper()
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	f.setPolicy("ops", items.TierStandard, 2)
	ver := f.putItem(k2Item, "ops", items.TierStandard)
	if ver.Def.K != 2 {
		t.Fatalf("def K %d", ver.Def.K)
	}
	return f, ver
}

// storeRequest stores a signed request of requester for item directly in
// the server's store (no admin mail) and returns its id.
func (f *fx) storeRequest(requester *identity.Identity, item [16]byte) [16]byte {
	f.t.Helper()
	var rid [16]byte
	rand.Read(rid[:])
	s, err := items.NewRequest(requester, items.Request{RequestID: rid, ItemID: item, Want: time.Hour})
	if err != nil {
		f.t.Fatal(err)
	}
	var none wire.Enc
	items.EncodeEnvelopes(&none, nil)
	if _, err := f.s.st.PutRequest(rid, s.Marshal(), none.Out(), f.clk.Now().Unix()); err != nil {
		f.t.Fatal(err)
	}
	return rid
}

// mkApprovalFor is approver's approval of request rid for grantee, from
// notBefore for d from now, with its reason envelopes.
func (f *fx) mkApprovalFor(ver items.Built, approver, grantee *identity.Identity, rid [16]byte, notBefore int64,
	uses uint32, rights uint8, d time.Duration) (wire.Signed, []items.Envelope, [16]byte) {
	f.t.Helper()
	app := items.Approval{RequestID: rid, NotBefore: notBefore, NotAfter: f.clk.Now().Add(d).Unix(), Uses: uses, Rights: rights}
	envs, err := items.SealApprovalReason(f.s.cur, ver.Version, kid(approver), grantee.Public(), &app, "on call")
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := items.Approve(ver.Version, ver.Def, recFor(ver, approver), approver, grantee.Public(), app)
	if err != nil {
		f.t.Fatal(err)
	}
	return s, envs, app.GrantID
}

func postBody(s wire.Signed, envs []items.Envelope) []byte {
	return proto.Reasoned{Signed: s.Marshal(), Envelopes: envs}.Marshal()
}

// getGrant is id's GetGrant of grant.
func (f *fx) getGrant(id *identity.Identity, grant [16]byte) (proto.GrantView, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeGetGrant, proto.GrantID{ID: grant}.Marshal())
	if perr != nil {
		return proto.GrantView{}, perr
	}
	v, err := proto.UnmarshalGrantView(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	return v, nil
}

func (f *fx) pendingGrants(id *identity.Identity) []proto.PendingGrant {
	f.t.Helper()
	l, err := proto.UnmarshalPendingGrants(f.ok(f.sess(id), proto.TypePendingGrants, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return l.Grants
}

// grantMails is the MailGrant bodies in id's mailbox.
func (f *fx) grantMails(id *identity.Identity) [][]byte { return f.mailOf(id, proto.MailGrant) }

func (f *fx) wantCode(perr *proto.Error, code uint16, what string) {
	f.t.Helper()
	if perr == nil || perr.Code != code {
		f.t.Fatalf("%s: %v, want code %d", what, perr, code)
	}
}

func (f *fx) approvalCount(id [16]byte) int {
	f.t.Helper()
	g, err := f.s.st.Grant(id)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(g.Approvals)
}

// TestTwoApprovalsComplete: one of two approvals makes a pending grant
// that admins see and that releases nothing; the second completes it, the
// grantee is told once, reads both approvals, and gets W.
func TestTwoApprovalsComplete(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))

	v, perr := f.getGrant(f.f2, id)
	if perr != nil || v.Complete || v.Need != 2 || len(v.Approvals) != 1 || v.ID != id {
		t.Fatalf("pending view: %+v %v", v, perr)
	}
	_, perr = f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodePendingGrant, "fetch of a pending grant")
	if n := len(f.grantMails(f.m2)); n != 0 {
		t.Fatalf("%d grant mails for a pending grant", n)
	}
	if ps := f.pendingGrants(f.f2); len(ps) != 1 || ps[0].ID != id || ps[0].RequestID != rid || ps[0].Approvals != 1 || ps[0].Grantee != kid(f.m2) || ps[0].ItemID != k2Item {
		t.Fatalf("pending list: %+v", ps)
	}

	b, benv, id2 := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, 2*time.Hour)
	if id2 != id {
		t.Fatal("two approvers of one request got two grant ids")
	}
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv))
	ms := f.grantMails(f.m2)
	if len(ms) != 1 || !bytes.Equal(ms[0], id[:]) {
		t.Fatalf("grant mails: %d", len(ms))
	}
	v, perr = f.getGrant(f.m2, id)
	if perr != nil || !v.Complete || len(v.Approvals) != 2 ||
		!bytes.Equal(v.Approvals[0].Signed, a.Marshal()) || !bytes.Equal(v.Approvals[1].Signed, b.Marshal()) {
		t.Fatalf("complete view: %+v %v", v, perr)
	}
	for _, ap := range v.Approvals {
		if len(ap.Envelopes) != 1 || ap.Envelopes[0].To != kid(f.m2) {
			t.Fatal("the grantee's view carries another envelope than its own")
		}
	}
	sealed, perr := f.fetchW(f.m2, id)
	if perr != nil {
		t.Fatal(perr)
	}
	if w, err := f.m2.Open(proto.InfoW, sealed); err != nil || !bytes.Equal(w, ver.Version.W) {
		t.Fatalf("W: %v", err)
	}
	if ps := f.pendingGrants(f.f1); len(ps) != 0 {
		t.Fatalf("a complete grant is listed as pending: %+v", ps)
	}
}

// TestSameApproverTwice: a second, different approval by the same admin is
// refused (CodeConflict) and the grant stays at one of two; the same bytes
// again are a retry and succeed.
func TestSameApproverTwice(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	again, aenv2, _ := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, 2*time.Hour)
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(again, aenv2), proto.CodeConflict)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	if n := f.approvalCount(id); n != 1 {
		t.Fatalf("%d approvals", n)
	}
	if v, _ := f.getGrant(f.f1, id); v.Complete || len(v.Approvals) != 1 {
		t.Fatalf("view: %+v", v)
	}
}

// TestApprovalMismatch: a second approval with other Uses than the first
// is refused (ErrMismatch → CodeRefused) and not stored.
func TestApprovalMismatch(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 1, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 2, items.RightsUse, time.Hour)
	f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv), proto.CodeRefused)
	if n := f.approvalCount(id); n != 1 {
		t.Fatalf("%d approvals", n)
	}
}

// TestStuckRefusesApproval: once the tier has fewer than k+1 admins, a new
// approval is refused with CodeStuck; a grant completed before still
// releases W.
func TestStuckRefusesApproval(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, done := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv))

	f.apply(mkEntry(teamlog.KindScopeAdminRemove, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	if f.s.cur.Approvable("ops", uint8(items.TierStandard)) {
		t.Fatal("ops standard is not stuck")
	}
	rid2 := f.storeRequest(f.m2, k2Item)
	c, cenv, _ := f.mkApprovalFor(ver, f.f1, f.m2, rid2, nb, 0, items.RightsUse, time.Hour)
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(c, cenv), proto.CodeStuck)
	if _, perr := f.fetchW(f.m2, done); perr != nil {
		t.Fatalf("a complete grant on a stuck tier: %v", perr)
	}
}

// TestRaiseKInvalidatesGrants (P2-15): a one-approval grant made under
// k 1 releases no W once k is 2: CodeNoGrant (re-request).
func TestRaiseKInvalidatesGrants(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem(k2Item, "ops", items.TierStandard)
	_, g := f.approve(ver, f.f2, f.m2, 0, items.RightsUse, time.Hour)
	if _, perr := f.fetchW(f.m2, g); perr != nil {
		t.Fatal(perr)
	}
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	f.setPolicy("ops", items.TierStandard, 2)
	_, perr := f.fetchW(f.m2, g)
	f.wantCode(perr, proto.CodeNoGrant, "fetch after the k raise")
}

// TestApproveCompleteGrantOnce: a second admin approving a request whose
// grant is complete makes no second grant and no second notice; W is
// released once for a one-use grant.
func TestApproveCompleteGrantOnce(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem(k2Item, "ops", items.TierStandard)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 1, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(a, aenv))
	b, benv, id2 := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 1, items.RightsUse, time.Hour)
	if id2 != id {
		t.Fatal("grant ids differ")
	}
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(b, benv), proto.CodeRefused)
	if n := f.approvalCount(id); n != 1 {
		t.Fatalf("%d approvals on the complete grant", n)
	}
	if n := len(f.grantMails(f.m2)); n != 1 {
		t.Fatalf("%d grant mails", n)
	}
	if _, perr := f.fetchW(f.m2, id); perr != nil {
		t.Fatal(perr)
	}
	_, perr := f.fetchW(f.m2, id)
	f.wantCode(perr, proto.CodeExhausted, "second fetch")
	if rs, err := f.s.st.Releases(id); err != nil || len(rs) != 1 {
		t.Fatalf("releases: %d %v", len(rs), err)
	}
}

// TestPendingGrantEpochSuperseded (PF-10): once the version's current
// epoch moves, an approval of the old epoch is refused (CodeEpochChanged,
// retryable), the stale pending grant is no longer shown, and tick drops
// it.
func TestPendingGrantEpochSuperseded(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	SetEpochForTest(t, k2Item, 1, 1)
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	perr := f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv), proto.CodeEpochChanged)
	if !perr.Retryable() {
		t.Fatal("CodeEpochChanged is not retryable")
	}
	_, perr = f.getGrant(f.f1, id)
	f.wantCode(perr, proto.CodeNotFound, "view of a stale pending grant")
	if ps := f.pendingGrants(f.f1); len(ps) != 0 {
		t.Fatalf("stale pending grant listed: %+v", ps)
	}
	f.s.tick(f.clk.Add(time.Second))
	if _, err := f.s.st.Grant(id); err == nil {
		t.Fatal("tick kept the stale pending grant")
	}
}

// TestPendingGrantExpiry: tick drops a pending grant past its earliest
// NotAfter, and one older than PendingLife.
func TestPendingGrantExpiry(t *testing.T) {
	f, ver := k2(t)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	short, senv, sid := f.mkApprovalFor(ver, f.f1, f.m2, f.storeRequest(f.m2, k2Item), nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(short, senv))
	long, lenv, lid := f.mkApprovalFor(ver, f.f1, f.m2, f.storeRequest(f.m2, k2Item), nb, 0, items.RightsUse, 30*24*time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(long, lenv))
	f.s.tick(f.clk.Add(time.Hour))
	if _, err := f.s.st.Grant(sid); err == nil {
		t.Fatal("tick kept a pending grant past its NotAfter")
	}
	if _, err := f.s.st.Grant(lid); err != nil {
		t.Fatalf("tick dropped a live pending grant: %v", err)
	}
	f.s.tick(f.clk.Add(PendingLife))
	if _, err := f.s.st.Grant(lid); err == nil {
		t.Fatal("tick kept a pending grant older than PendingLife")
	}
}

// TestConcurrentApprovals: two admins post the approvals of one grant at
// once: one complete grant and exactly one notice.
func TestConcurrentApprovals(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	var wg sync.WaitGroup
	errs := make([]*proto.Error, 2)
	for i, p := range []struct {
		who  *identity.Identity
		body []byte
	}{{f.f1, postBody(a, aenv)}, {f.f2, postBody(b, benv)}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i], _ = call(t, f.s, f.sess(p.who), proto.TypePostApproval, p.body)
		}()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("posts: %v, %v", errs[0], errs[1])
	}
	g, err := f.s.st.Grant(id)
	if err != nil || !g.Complete || len(g.Approvals) != 2 {
		t.Fatalf("grant: %v complete %v, %d approvals", err, g.Complete, len(g.Approvals))
	}
	if n := len(f.grantMails(f.m2)); n != 1 {
		t.Fatalf("%d grant mails", n)
	}
}

// TestGetGrantVisibility: a member who is not an admin of the scope sees
// no grant, nor pending ones; the grantee sees its grant only once it is
// complete.
func TestGetGrantVisibility(t *testing.T) {
	f, ver := k2(t)
	f.addMember(f.m4(), "m4", "ops")
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	_, perr := f.getGrant(f.m4(), id)
	f.wantCode(perr, proto.CodeNotFound, "a non-admin member's view")
	_, perr = f.getGrant(f.m2, id)
	f.wantCode(perr, proto.CodeNotFound, "the grantee's view of a pending grant")
	for _, who := range []*identity.Identity{f.m4(), f.m2} {
		if ps := f.pendingGrants(who); len(ps) != 0 {
			t.Fatalf("a non-admin lists pending grants: %+v", ps)
		}
	}
	if v, perr := f.getGrant(f.m1, id); perr != nil || len(v.Approvals) != 1 {
		t.Fatalf("a scope admin's view: %v", perr)
	}
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv))
	if _, perr := f.getGrant(f.m2, id); perr != nil {
		t.Fatalf("the grantee's view of its complete grant: %v", perr)
	}
	_, perr = f.getGrant(f.m4(), id)
	f.wantCode(perr, proto.CodeNotFound, "a non-admin member's view of a complete grant")
}

// TestGrantCrashHeals: a crash after the completing approval is stored,
// before the grant is marked complete and the grantee told: the restart
// (load) completes the grant by itself, once (final review I-2: no real
// client can post the same approval again). A repeat post of the same
// bytes afterwards changes nothing.
func TestGrantCrashHeals(t *testing.T) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	storeFail = func(op string) bool { return op == "approval-stored" }
	f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv), proto.CodeInternal)
	storeFail = nil
	if g, err := f.s.st.Grant(id); err != nil || g.Complete || len(g.Approvals) != 2 {
		t.Fatalf("after the crash: %v, complete %v", err, g.Complete)
	}
	f.reopen()
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete || len(g.Approvals) != 2 {
		t.Fatalf("after the restart: %v, complete %v", err, g.Complete)
	}
	if n := len(f.grantMails(f.m2)); n != 1 {
		t.Fatalf("%d grant mails after the restart", n)
	}
	f.s.tick(f.clk.Add(time.Second))
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv))
	if n := len(f.grantMails(f.m2)); n != 1 {
		t.Fatalf("%d grant mails", n)
	}
	if _, perr := f.fetchW(f.m2, id); perr != nil {
		t.Fatal(perr)
	}
}

// crashedGrant stores both approvals of a k 2 grant and fails the
// completion, leaving a pending grant that holds what it needs. It returns
// the grant id and the completing approval's post body.
func crashedGrant(t *testing.T) (*fx, [16]byte, []byte) {
	f, ver := k2(t)
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	body := postBody(b, benv)
	storeFail = func(op string) bool { return op == "approval-stored" }
	f.refused(f.sess(f.f2), proto.TypePostApproval, body, proto.CodeInternal)
	storeFail = nil
	if g, err := f.s.st.Grant(id); err != nil || g.Complete || len(g.Approvals) != 2 {
		t.Fatalf("after the crash: %v, complete %v", err, g.Complete)
	}
	return f, id, body
}

// TestRepeatApprovalHealsOnce: a repeat post of the stored completing
// approval completes a ready grant once, and again changes nothing.
func TestRepeatApprovalHealsOnce(t *testing.T) {
	f, id, body := crashedGrant(t)
	f.ok(f.sess(f.f2), proto.TypePostApproval, body)
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
		t.Fatalf("the repeat did not complete the grant: %v", err)
	}
	f.ok(f.sess(f.f2), proto.TypePostApproval, body)
	if n := len(f.grantMails(f.m2)); n != 1 {
		t.Fatalf("%d grant mails", n)
	}
	if _, perr := f.fetchW(f.m2, id); perr != nil {
		t.Fatal(perr)
	}
}

// TestRepeatApprovalStuckTierWaits: a repeat post completes a grant only
// under tick's gates: on a stuck tier it is refused (CodeStuck, as a new
// approval is) and the grant stays pending, with no notice.
func TestRepeatApprovalStuckTierWaits(t *testing.T) {
	f, id, body := crashedGrant(t)
	f.apply(mkEntry(teamlog.KindScopeAdminRemove, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	if f.s.cur.Approvable("ops", uint8(items.TierStandard)) {
		t.Fatal("ops standard is not stuck")
	}
	f.refused(f.sess(f.f2), proto.TypePostApproval, body, proto.CodeStuck)
	if g, err := f.s.st.Grant(id); err != nil || g.Complete {
		t.Fatalf("a repeat completed a grant of a stuck tier: %v", err)
	}
	if n := len(f.grantMails(f.m2)); n != 0 {
		t.Fatalf("%d grant mails", n)
	}
}

// TestRepeatApprovalStaleGrantNotCompleted: a stale pending grant counts as
// absent (PF-10): a repeat post does not complete it.
func TestRepeatApprovalStaleGrantNotCompleted(t *testing.T) {
	f, id, body := crashedGrant(t)
	SetEpochForTest(t, k2Item, 1, 1)
	f.refused(f.sess(f.f2), proto.TypePostApproval, body, proto.CodeEpochChanged)
	if g, err := f.s.st.Grant(id); err == nil && g.Complete {
		t.Fatal("a repeat completed a stale grant")
	}
	if n := len(f.grantMails(f.m2)); n != 0 {
		t.Fatalf("%d grant mails", n)
	}
}

// TestGrantCompletedByTick (final review I-2): the completion of a grant
// that holds its approvals is retried by tick, without a restart: after a
// crash right after the last approval was stored, and after the grantee's
// notice queue was full (CodeFull to the approver). A stuck tier's grant
// waits; a grant still short of approvals stays pending.
func TestGrantCompletedByTick(t *testing.T) {
	t.Run("crash", func(t *testing.T) {
		f, ver := k2(t)
		rid := f.storeRequest(f.m2, k2Item)
		nb := f.clk.Now().Add(-time.Minute).Unix()
		a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
		f.s.tick(f.clk.Add(time.Second))
		if g, _ := f.s.st.Grant(id); g.Complete {
			t.Fatal("tick completed a grant with 1 of 2 approvals")
		}
		b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		storeFail = func(op string) bool { return op == "approval-stored" }
		f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv), proto.CodeInternal)
		storeFail = nil
		// The tier is stuck for a while: the grant waits.
		f.apply(mkEntry(teamlog.KindScopeAdminRemove, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
		f.s.tick(f.clk.Add(time.Second))
		if g, _ := f.s.st.Grant(id); g.Complete || len(f.grantMails(f.m2)) != 0 {
			t.Fatal("tick completed a grant of a stuck tier")
		}
		f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
		f.s.tick(f.clk.Add(time.Second))
		if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
			t.Fatalf("tick did not complete the grant: %v", err)
		}
		f.s.tick(f.clk.Add(time.Second))
		if n := len(f.grantMails(f.m2)); n != 1 {
			t.Fatalf("%d grant mails", n)
		}
		if _, perr := f.fetchW(f.m2, id); perr != nil {
			t.Fatal(perr)
		}
	})
	t.Run("approver removed", func(t *testing.T) {
		// Both approvals are stored, then one approver stops being an
		// admin of the scope: the approvals are no longer valid, and tick
		// must not complete the grant (completeGrant runs ValidGrant on
		// the current state before anything is queued or marked).
		f, ver := k2(t)
		f.addMember(f.m3, "m3", "ops")
		f.scopeAdmin(f.m3, "ops", true) // N = 4: removing m1 leaves the tier approvable
		rid := f.storeRequest(f.m2, k2Item)
		nb := f.clk.Now().Add(-time.Minute).Unix()
		a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
		b, benv, _ := f.mkApprovalFor(ver, f.m1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		storeFail = func(op string) bool { return op == "approval-stored" }
		f.refused(f.sess(f.m1), proto.TypePostApproval, postBody(b, benv), proto.CodeInternal)
		storeFail = nil
		if g, err := f.s.st.Grant(id); err != nil || g.Complete || len(g.Approvals) != 2 {
			t.Fatalf("after the crash: %v, complete %v", err, g.Complete)
		}
		f.scopeAdmin(f.m1, "ops", false)
		f.s.tick(f.clk.Add(time.Second))
		f.s.tick(f.clk.Add(time.Second))
		if g, err := f.s.st.Grant(id); err == nil && g.Complete {
			t.Fatal("tick completed a grant whose approver is no longer an admin")
		}
		if n := len(f.grantMails(f.m2)); n != 0 {
			t.Fatalf("%d grant mails", n)
		}
		if _, perr := f.fetchW(f.m2, id); perr == nil {
			t.Fatal("W released for the grant")
		}
	})
	t.Run("full notice queue", func(t *testing.T) {
		f, ver := k2(t)
		rid := f.storeRequest(f.m2, k2Item)
		nb := f.clk.Now().Add(-time.Minute).Unix()
		a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
		// Fill the grantee's notice queue with notices that tick will find
		// invalid (no such grant) and drop.
		for i := range store.MaxOutbox {
			var tag [16]byte
			tag[0], tag[1], tag[15] = byte(i), byte(i>>8), 0xee
			if err := f.s.st.QueueOut(kid(f.m2), proto.MailRevoked, tag, tag[:]); err != nil {
				t.Fatal(err)
			}
		}
		b, benv, _ := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(b, benv), proto.CodeFull)
		if g, err := f.s.st.Grant(id); err != nil || g.Complete || len(g.Approvals) != 2 {
			t.Fatalf("after CodeFull: %v, complete %v", err, g.Complete)
		}
		f.s.tick(f.clk.Add(time.Second)) // drops the bad notices, then completes
		if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
			t.Fatalf("tick did not complete the grant: %v", err)
		}
		if n := len(f.grantMails(f.m2)); n != 1 {
			t.Fatalf("%d grant mails", n)
		}
	})
}

// TestPendingGrantsCanonical (final review, T5 m-7): the server lists
// pending grants in grant id order whatever order they were made in, so
// the strict client decoder (ids unique and ascending) takes its list.
func TestPendingGrantsCanonical(t *testing.T) {
	f, ver := k2(t)
	want := map[[16]byte]bool{}
	for range 8 {
		rid := f.storeRequest(f.m2, k2Item)
		nb := f.clk.Now().Add(-time.Minute).Unix()
		a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
		want[id] = true
		f.clk.Add(time.Second)
	}
	got := f.pendingGrants(f.f2) // decodes strictly
	if len(got) != len(want) {
		t.Fatalf("%d pending grants listed, want %d", len(got), len(want))
	}
	for _, g := range got {
		if !want[g.ID] {
			t.Fatalf("unknown grant %x", g.ID)
		}
	}
}

// TestApprovalWithoutRequest: the first approval of a grant must name a
// stored request by the grantee for the approval's item (CodeRefused
// otherwise).
func TestApprovalWithoutRequest(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem(k2Item, "ops", items.TierStandard)
	other := f.putItem([16]byte{0x71}, "ops", items.TierStandard)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	var unknown [16]byte
	rand.Read(unknown[:])
	cases := map[string][16]byte{
		"unknown request":       unknown,
		"another member's":      f.storeRequest(f.m1, k2Item),
		"for another item":      f.storeRequest(f.m2, other.Version.ItemID),
		"another admin's (f1)":  f.storeRequest(f.f1, k2Item),
		"another member's (m1)": f.storeRequest(f.m1, other.Version.ItemID),
	}
	for name, rid := range cases {
		a, aenv, id := f.mkApprovalFor(ver, f.f2, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(a, aenv), proto.CodeRefused)
		if _, err := f.s.st.Grant(id); err == nil {
			t.Fatalf("%s: stored", name)
		}
	}
	a, aenv, _ := f.mkApprovalFor(ver, f.f2, f.m2, f.storeRequest(f.m2, k2Item), nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(a, aenv))
}

// TestGrantViewCarriesRequest (P2-10): an admin's GetGrant returns the
// member's signed request as posted, with that admin's envelope only, so
// a joining admin can read the member's reason.
func TestGrantViewCarriesRequest(t *testing.T) {
	f, ver := k2(t)
	const reason = "deploy 4711"
	r := items.Request{RequestID: [16]byte{0x5a}, ItemID: k2Item, Want: time.Hour}
	renv, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m2), &r, reason)
	if err != nil {
		t.Fatal(err)
	}
	req, err := items.NewRequest(f.m2, r)
	if err != nil {
		t.Fatal(err)
	}
	f.ok(f.sess(f.m2), proto.TypePostRequest, proto.Reasoned{Signed: req.Marshal(), Envelopes: renv}.Marshal())
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, r.RequestID, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	v, perr := f.getGrant(f.f2, id)
	if perr != nil {
		t.Fatal(perr)
	}
	if !bytes.Equal(v.Request.Signed, req.Marshal()) || len(v.Request.Envelopes) != 1 || v.Request.Envelopes[0].To != kid(f.f2) {
		t.Fatalf("request in the view: %d envelopes", len(v.Request.Envelopes))
	}
	q, err := items.VerifyRequest(f.s.cur, req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := items.OpenReason(f.f2.Open, kid(f.f2), q.ReasonContext(testTeam), q.ReasonC, v.Request.Envelopes); err != nil || got != reason {
		t.Fatalf("the joining admin reads %q, %v", got, err)
	}
	if len(v.Approvals[0].Envelopes) != 1 || v.Approvals[0].Envelopes[0].To != kid(f.f2) {
		t.Fatal("the approval carries another envelope than the caller's")
	}
}

// TestRevokePendingGrant: revoking a pending grant drops it, with no
// revocation notice (it was never announced); a later approval of the
// same request starts the grant anew.
func TestRevokePendingGrant(t *testing.T) {
	f, ver := k2(t)
	f.addMember(f.m4(), "m4", "ops")
	rid := f.storeRequest(f.m2, k2Item)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	a, aenv, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	f.refused(f.sess(f.m4()), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal(), proto.CodeNotAdmin)
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal())
	if _, err := f.s.st.Grant(id); err == nil {
		t.Fatal("the revoked pending grant is still stored")
	}
	_, perr := f.getGrant(f.f1, id)
	f.wantCode(perr, proto.CodeNotFound, "view of a revoked pending grant")
	_, perr = f.getGrant(f.m2, id)
	f.wantCode(perr, proto.CodeNotFound, "the grantee's view")
	if n := len(f.mailOf(f.m2, proto.MailRevoked)); n != 0 {
		t.Fatalf("%d revocation notices for a pending grant", n)
	}
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(a, aenv))
	if n := f.approvalCount(id); n != 1 {
		t.Fatalf("%d approvals after re-approving", n)
	}
}

// postRequest has id post a request for item, with request id rid.
func (f *fx) postRequest(id *identity.Identity, item, rid [16]byte) *proto.Error {
	f.t.Helper()
	req, err := items.NewRequest(id, items.Request{RequestID: rid, ItemID: item, Want: time.Hour})
	if err != nil {
		f.t.Fatal(err)
	}
	_, perr, _ := call(f.t, f.s, f.sess(id), proto.TypePostRequest, proto.Reasoned{Signed: req.Marshal()}.Marshal())
	return perr
}

// TestStoredRequestsPerMember: one member's stored requests stop at
// store.MaxRequestsPerMember (CodeFull) while another member's request is
// still stored; a request no admin mailbox took is not kept; a request
// whose grant completed is handled and gives its place back.
func TestStoredRequestsPerMember(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem(k2Item, "ops", items.TierStandard)
	f.s.maxHeldRequests = store.MaxRequestsPerMember + 8 // the mailbox cap is not what is tested
	for i := range store.MaxRequestsPerMember {
		if perr := f.postRequest(f.m1, k2Item, [16]byte{1, byte(i)}); perr != nil {
			t.Fatalf("request %d: %v", i, perr)
		}
	}
	perr := f.postRequest(f.m1, k2Item, [16]byte{2})
	f.wantCode(perr, proto.CodeFull, "a request past the member's share")
	if _, _, err := f.s.st.Request([16]byte{2}); err == nil {
		t.Fatal("the refused request was stored")
	}
	if perr := f.postRequest(f.m2, k2Item, [16]byte{3}); perr != nil {
		t.Fatalf("another member's request: %v", perr)
	}

	// Answered: the grant completes and the request is dropped, so m1
	// may request again.
	a, aenv, _ := f.mkApprovalFor(ver, f.f2, f.m1, [16]byte{1, 0}, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f2), proto.TypePostApproval, postBody(a, aenv))
	if _, _, err := f.s.st.Request([16]byte{1, 0}); err == nil {
		t.Fatal("a handled request is still stored")
	}
	if perr := f.postRequest(f.m1, k2Item, [16]byte{2}); perr != nil {
		t.Fatalf("after a request was handled: %v", perr)
	}

	// Undelivered: no admin mailbox takes it, so it is not kept.
	f.s.maxHeldRequests = 0
	perr = f.postRequest(f.m2, k2Item, [16]byte{4})
	f.wantCode(perr, proto.CodeFull, "an undelivered request")
	if _, _, err := f.s.st.Request([16]byte{4}); err == nil {
		t.Fatal("an undelivered request was kept")
	}
	// A retry of a request stored before keeps it, even undelivered.
	f.wantCode(f.postRequest(f.m2, k2Item, [16]byte{3}), proto.CodeFull, "an undelivered retry")
	if _, _, err := f.s.st.Request([16]byte{3}); err != nil {
		t.Fatalf("an earlier request was dropped by its retry: %v", err)
	}
}

// TestUnreadyGrantNotRetried: a pending grant that holds its approvals but
// whose approver is no longer an admin of the scope is read once by tick's
// completeReady, then skipped while the state and its approvals stay the
// same (no re-read at every tick), and never completed; a sibling grant
// completes meanwhile. A state change makes completeReady read it once
// more, and re-admitting the approver lets it complete: it is skipped,
// never dropped.
func TestUnreadyGrantNotRetried(t *testing.T) {
	f, ver := k2(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true) // N = 4: removing m1 leaves the tier approvable
	nb := f.clk.Now().Add(-time.Minute).Unix()
	// crashed stores both approvals of a grant for grantee, the second
	// one's completion failing: a pending grant that holds what it needs.
	crashed := func(grantee, first, second *identity.Identity) [16]byte {
		t.Helper()
		rid := f.storeRequest(grantee, k2Item)
		a, aenv, id := f.mkApprovalFor(ver, first, grantee, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(first), proto.TypePostApproval, postBody(a, aenv))
		b, benv, _ := f.mkApprovalFor(ver, second, grantee, rid, nb, 0, items.RightsUse, time.Hour)
		storeFail = func(op string) bool { return op == "approval-stored" }
		f.refused(f.sess(second), proto.TypePostApproval, postBody(b, benv), proto.CodeInternal)
		storeFail = nil
		if g, err := f.s.st.Grant(id); err != nil || g.Complete || len(g.Approvals) != 2 {
			t.Fatalf("after the crash: %v, complete %v", err, g.Complete)
		}
		return id
	}
	bad := crashed(f.m2, f.f1, f.m1)
	sibling := crashed(f.m3, f.f1, f.f2)
	f.scopeAdmin(f.m1, "ops", false)

	reads := map[[16]byte]int{}
	completeReadHook = func(id [16]byte) { reads[id]++ }
	t.Cleanup(func() { completeReadHook = nil })
	f.s.tick(f.clk.Add(time.Second))
	if reads[bad] != 1 {
		t.Fatalf("first tick read the grant %d times, want 1", reads[bad])
	}
	if g, err := f.s.st.Grant(sibling); err != nil || !g.Complete {
		t.Fatalf("the sibling grant did not complete: %v", err)
	}
	for range 3 {
		f.s.tick(f.clk.Add(time.Second))
	}
	if reads[bad] != 1 {
		t.Fatalf("later ticks re-read the grant: %d reads", reads[bad])
	}
	if g, err := f.s.st.Grant(bad); err != nil || g.Complete || len(f.grantMails(f.m2)) != 0 {
		t.Fatalf("the grant: %v, complete %v, %d mails", err, g.Complete, len(f.grantMails(f.m2)))
	}
	// An unrelated state change: read once more, still not completed.
	f.scope("dev")
	f.s.tick(f.clk.Add(time.Second))
	f.s.tick(f.clk.Add(time.Second))
	if reads[bad] != 2 {
		t.Fatalf("after a state change: %d reads, want 2", reads[bad])
	}
	if g, err := f.s.st.Grant(bad); err != nil || g.Complete {
		t.Fatalf("the grant after a state change: %v, complete %v", err, g.Complete)
	}
	// m1 is an admin again: its approval is valid, and the grant completes.
	f.scopeAdmin(f.m1, "ops", true)
	f.s.tick(f.clk.Add(time.Second))
	if g, err := f.s.st.Grant(bad); err != nil || !g.Complete {
		t.Fatalf("the grant after re-admitting its approver: %v", err)
	}
	if _, perr := f.fetchW(f.m2, bad); perr != nil {
		t.Fatal(perr)
	}
	f.s.mu.Lock()
	n := len(f.s.unready)
	f.s.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d grants still marked unready", n)
	}
}

// TestUnreadyGrantRecreated: a grant marked unready, then dropped (as a
// re-share drops a stale pending grant: dropGrant) and re-created under
// the same id with valid approvals, the same count, in the same second and
// with no log change, is read again at the next tick and completes: the
// mark went with the drop.
func TestUnreadyGrantRecreated(t *testing.T) {
	f, ver := k2(t)
	f.addMember(f.m3, "m3", "ops")
	f.scopeAdmin(f.m3, "ops", true)
	nb := f.clk.Now().Add(-time.Minute).Unix()
	rid := f.storeRequest(f.m2, k2Item)
	crash := func(first, second *identity.Identity) [16]byte {
		t.Helper()
		a, aenv, id := f.mkApprovalFor(ver, first, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		f.ok(f.sess(first), proto.TypePostApproval, postBody(a, aenv))
		b, benv, _ := f.mkApprovalFor(ver, second, f.m2, rid, nb, 0, items.RightsUse, time.Hour)
		storeFail = func(op string) bool { return op == "approval-stored" }
		f.refused(f.sess(second), proto.TypePostApproval, postBody(b, benv), proto.CodeInternal)
		storeFail = nil
		return id
	}
	id := crash(f.f1, f.m1)
	f.scopeAdmin(f.m1, "ops", false)
	reads := 0
	completeReadHook = func(g [16]byte) {
		if g == id {
			reads++
		}
	}
	t.Cleanup(func() { completeReadHook = nil })
	f.s.tick(f.clk.Now())
	f.s.tick(f.clk.Now())
	if reads != 1 {
		t.Fatalf("%d reads before the drop, want 1 (marked unready)", reads)
	}
	f.s.mu.Lock()
	err := f.s.dropGrant(id)
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if again := crash(f.f1, f.f2); again != id {
		t.Fatalf("re-created under another id %x", again[:4])
	}
	f.s.tick(f.clk.Now())
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete || reads != 2 {
		t.Fatalf("the re-created grant: %v, complete %v, %d reads", err, g.Complete, reads)
	}
}
