package client

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// TestPolicyChanges (§14, P2-8): policy and admin-set changes on the
// loopback fixture with real clients, each followed by the re-share it
// starts (P2-6), and what they do to grants (P2-7, P2-15, controller
// ruling: a complete grant survives a re-share).
func TestPolicyChanges(t *testing.T) {
	t.Run("raise k 1 to 2", testRaiseK)
	t.Run("add an admin", testAddAdmin)
	t.Run("remove an admin", testRemoveAdmin)
	t.Run("below k+1 is stuck, below k is refused", testStuckAndBelowK)
}

// shareOf opens name's own share of the version pr names, from the record
// of the current epoch that PrepareApprove fetched and verified.
func (tm *team) shareOf(name string, pr PendingRequest) []byte {
	tm.t.Helper()
	def, err := items.UnmarshalShareDef(pr.Share.Def)
	if err != nil {
		tm.t.Fatal(err)
	}
	sr, err := wire.UnmarshalSigned(pr.Share.Share)
	if err != nil {
		tm.t.Fatal(err)
	}
	rec, err := items.UnmarshalShareRecord(sr.Body)
	if err != nil {
		tm.t.Fatal(err)
	}
	s, err := items.ShareOf(pr.Version, def, rec, tm.ids[name])
	if err != nil {
		tm.t.Fatalf("%s's share: %v", name, err)
	}
	tm.t.Cleanup(func() { secmem.Wipe(s) })
	return s
}

// epochOf is the share epoch admin's approval of request rid would be
// made at (the current complete one).
func (tm *team) epochOf(admin string, rid [16]byte) uint32 {
	tm.t.Helper()
	return tm.prepare(admin, rid).Share.Epoch
}

// only keeps grant id alone in member's cache, so Use opens with it.
func (tm *team) only(member string, id [16]byte) {
	tm.t.Helper()
	c := tm.cl[member].Cache()
	for _, g := range c.List() {
		if g.GrantID != id {
			c.Remove(g.GrantID)
		}
	}
	if _, ok := c.Get(id); !ok {
		tm.t.Fatalf("%s holds no grant %x", member, id)
	}
}

// grantBy has the named admins approve request rid of member in turn, for
// an hour with uses, and returns the grant id; the member is told only
// after the last approval.
func (tm *team) grantBy(member string, rid [16]byte, uses uint32, admins ...string) [16]byte {
	tm.t.Helper()
	var id [16]byte
	for i, a := range admins {
		app := tm.approve(a, tm.prepare(a, rid), uses)
		id = app.GrantID
		r := tm.sync(member)
		if got := len(r.Granted); (i == len(admins)-1) != (got == 1) || got > 1 {
			tm.t.Fatalf("after %d of %d approvals the member got %d grants", i+1, len(admins), got)
		}
	}
	return id
}

// testRaiseK (Review Focus 4): k 1 → 2 on standard. A re-share to K 2
// starts. A counted grant of one approval stops at the server: a member
// whose client has not yet seen the raise reaches FetchW and is refused;
// after a sync it is told to request again. A grant of two approvals made
// at epoch 0 after the raise, before the re-share completes, opens after
// it; one approval at epoch 1 is only pending; two at epoch 1 open.
func testRaiseK(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 1)
	id := tm.put(items.TierStandard, "s3cret")
	one := tm.grant("carol", "alice", id, time.Hour, 5)
	tm.use("carol", id, "s3cret")

	carol := tm.cl["carol"]
	delete(tm.cl, "carol") // carol keeps the state of k 1
	tm.setK("ops", teamlog.TierStandard, 2)
	tp := tm.tap("alice")
	if r := tm.reshare("alice"); len(r.Sent) != 1 || r.Sent[0].Epoch != 1 {
		t.Fatalf("no re-share after the raise: %+v", r)
	}
	if tp.count(proto.TypePostSubShares) != 1 {
		t.Fatal("alice posted no sub-shares")
	}
	tm.cl["carol"] = carol
	ct := tm.tap("carol")
	if _, err := carol.Use(ctx(t), id); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("a 1-approval grant after the raise, from a stale client: %v", err)
	}
	if ct.count(proto.TypeFetchW) != 1 {
		t.Fatalf("the stale client sent %d FetchW (the server must be the one refusing)", ct.count(proto.TypeFetchW))
	}
	r := tm.sync("carol")
	if len(r.Rerequest) != 1 || r.Rerequest[0] != one.GrantID {
		t.Fatalf("after the raise: removed %v, re-request %v", r.Removed, r.Rerequest)
	}

	// Two approvals at epoch 0 while the re-share is in progress.
	rid := tm.ask("carol", id, time.Hour)
	if e := tm.epochOf("bob", rid); e != 0 {
		t.Fatalf("epoch %d before the re-share completes", e)
	}
	two0 := tm.grantBy("carol", rid, 0, "alice", "bob")
	tm.reshareAll("alice", "bob", "dave")
	rid1 := tm.ask("carol", id, time.Hour)
	if e := tm.epochOf("dave", rid1); e != 1 {
		t.Fatalf("epoch %d after the re-share", e)
	}
	tm.only("carol", two0)
	tm.use("carol", id, "s3cret")

	// One approval at epoch 1 is pending; a second completes it.
	tm.approve("dave", tm.prepare("dave", rid1), 0)
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatal("one approval of two made a grant")
	}
	app := tm.approve("bob", tm.prepare("bob", rid1), 0)
	if r := tm.sync("carol"); len(r.Granted) != 1 || app.Epoch != 1 {
		t.Fatalf("two approvals at epoch %d: %v", app.Epoch, r.Granted)
	}
	tm.only("carol", app.GrantID)
	tm.use("carol", id, "s3cret")
}

// testAddAdmin: with k 2 and three admins, erin becomes an admin; the
// re-share to epoch 1 includes her (the old holders send, every holder
// derives), and she approves with bob.
func testAddAdmin(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	tm.makeAdmin("erin", "ops")
	if r := tm.reshare("erin"); len(r.Sent) != 0 || len(r.Derived) != 0 {
		t.Fatalf("erin acted before the senders were frozen: %+v", r)
	}
	tm.reshareAll("alice", "bob", "dave", "erin")
	rid := tm.ask("carol", id, time.Hour)
	pe := tm.prepare("erin", rid)
	if pe.Share.Epoch != 1 {
		t.Fatalf("erin's share is of epoch %d", pe.Share.Epoch)
	}
	if app := tm.approve("erin", pe, 1); app.Epoch != 1 || app.K != 2 {
		t.Fatalf("erin's approval: epoch %d, K %d", app.Epoch, app.K)
	}
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatal("erin's approval alone made a grant")
	}
	g := tm.grantBy("carol", rid, 1, "bob")
	tm.only("carol", g)
	tm.use("carol", id, "s3cret")
}

// testRemoveAdmin: with k 2 and four admins at epoch 1, erin is removed;
// the re-share to epoch 2 leaves her out, the server no longer serves her
// a share, and her epoch-1 share does not combine with a current admin's
// epoch-2 share into a key that opens, with W; two epoch-2 shares do.
func testRemoveAdmin(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	tm.makeAdmin("erin", "ops")
	tm.reshareAll("alice", "bob", "dave", "erin")
	rid := tm.ask("carol", id, time.Hour)
	pe := tm.prepare("erin", rid)
	if pe.Share.Epoch != 1 {
		t.Fatalf("erin's share is of epoch %d", pe.Share.Epoch)
	}
	erinOld := tm.shareOf("erin", pe)

	tm.govern("alice", "bob", teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("erin")}.Marshal()
	})
	if r := tm.reshare("erin"); len(r.Sent)+len(r.Derived) != 0 {
		t.Fatalf("the removed admin has a job: %+v", r)
	}
	tm.reshareAll("alice", "bob", "dave")
	if _, err := tm.cl["erin"].PrepareApprove(ctx(t), pe.Signed); err == nil {
		t.Fatal("the removed admin prepared an approval")
	}
	pb, pa := tm.prepare("bob", rid), tm.prepare("alice", rid)
	if pb.Share.Epoch != 2 || pa.Share.Epoch != 2 {
		t.Fatalf("shares of epochs %d and %d after the removal", pb.Share.Epoch, pa.Share.Epoch)
	}
	bobNew, aliceNew := tm.shareOf("bob", pb), tm.shareOf("alice", pa)

	// W, as the member gets it with a grant of two current approvals.
	g := tm.grantBy("carol", rid, 0, "alice", "bob")
	tm.only("carol", g)
	tm.use("carol", id, "s3cret")
	_, sealed := tm.cl["carol"].Cache().Parts(g)
	w, err := tm.ids["carol"].Open(proto.InfoW, sealed)
	if err != nil {
		t.Fatal(err)
	}
	defer secmem.Wipe(w)

	opens := func(shares ...[]byte) bool {
		a, err := shamir.Combine(shares)
		if err != nil {
			t.Fatalf("combine: %v", err)
		}
		defer secmem.Wipe(a)
		plain, err := items.OpenVersion(pb.Version, a, w)
		if err != nil {
			return false
		}
		_, secret, err := DecodeContent(plain)
		return err == nil && bytes.Equal(secret, []byte("s3cret"))
	}
	if !opens(aliceNew, bobNew) {
		t.Fatal("two current shares and W do not open")
	}
	mixed := 0
	for _, s := range [][]byte{aliceNew, bobNew} {
		if s[0] == erinOld[0] {
			continue // one x: Combine refuses the pair, which proves nothing
		}
		mixed++
		if opens(erinOld, s) {
			t.Fatal("the removed admin's old share opened with a current admin's new share")
		}
	}
	if mixed == 0 {
		t.Fatal("no pair at distinct x's")
	}
}

// testStuckAndBelowK: k 3 with four admins and a complete grant of three
// approvals. Removing erin leaves three admins, fewer than k+1: every
// admin client is told the tier is stuck, new approvals are refused before
// any prompt, and the existing grant still opens, before and after the
// re-share the removal starts. Removing dave too would leave two admins,
// fewer than k: the co-signer's client refuses it on the log's rule, as
// does teamlog itself, and nothing is appended.
func testStuckAndBelowK(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 1)
	tm.makeAdmin("erin", "ops")
	tm.setK("ops", teamlog.TierStandard, 3)
	id := tm.put(items.TierStandard, "s3cret")
	rid := tm.ask("carol", id, time.Hour)
	g := tm.grantBy("carol", rid, 3, "alice", "bob", "dave")
	tm.use("carol", id, "s3cret")
	rid2 := tm.ask("carol", id, time.Hour)
	tm.prepare("alice", rid2) // in alice's inbox, approvable for now

	tm.govern("alice", "bob", teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("erin")}.Marshal()
	})
	want := teamlog.StuckTier{Scope: "ops", Tier: teamlog.TierStandard, Admins: 3, K: 3}
	for _, n := range []string{"alice", "bob", "dave"} {
		if r := tm.sync(n); len(r.Stuck) != 1 || r.Stuck[0] != want {
			t.Fatalf("%s: stuck %+v", n, r.Stuck)
		}
	}
	for _, n := range []string{"carol", "erin"} {
		if r := tm.sync(n); len(r.Stuck) != 0 {
			t.Fatalf("%s, not an admin, told %+v", n, r.Stuck)
		}
	}
	for _, n := range []string{"alice", "bob", "dave"} {
		var pr PendingRequest
		for _, b := range tm.cl[n].Inbox().Requests {
			if p, err := tm.cl[n].DecodeRequest(b); err == nil && p.Request.RequestID == rid2 {
				pr = p
				if _, err := tm.cl[n].PrepareApprove(ctx(t), b); !errors.Is(err, ErrStuck) {
					t.Fatalf("%s prepares an approval on a stuck tier: %v", n, err)
				}
			}
		}
		if pr.Signed == nil {
			t.Fatalf("%s has no request", n)
		}
	}
	tm.only("carol", g)
	tm.use("carol", id, "s3cret")
	tm.reshareAll("alice", "bob", "dave")
	if st := tm.cl["alice"].State(); st.Approvable("ops", teamlog.TierStandard) || !st.Approvable("ops", teamlog.TierSensitive) {
		t.Fatal("standard (k 3) is not stuck, or sensitive (k 1) is")
	}
	tm.use("carol", id, "s3cret")

	// Below k: the log refuses.
	tm.sync("alice")
	pc, err := tm.cl["alice"].Propose(ctx(t), teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("dave")}.Marshal()
	})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	tm.sync("bob")
	ps, err := tm.cl["bob"].Pending(ctx(t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl["bob"].CoSign(ctx(t), ps[0]); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "fewer than its k") {
		t.Fatalf("co-signing a removal below k: %v", err)
	}
	st := tm.cl["bob"].State()
	both := ps[0].Entry
	sig := wire.Sign(tm.ids["bob"].Sign, both.Kind.Domain(), both.Body)
	both = merged(both, sig)
	if _, err := teamlog.Apply(st, both); !errors.Is(err, teamlog.ErrRule) {
		t.Fatalf("teamlog applies a removal below k: %v", err)
	}
	seq := st.Seq
	tm.f.CoSign()
	tm.syncAll()
	if got := tm.cl["alice"].State(); got.Seq != seq || !IsAdminOf(got, tm.kid("dave"), "ops") {
		t.Fatal("the removal below k was appended")
	}
}
