package client

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// ---- fixture: a scope with three admins and a member ----

// newOps founds a team whose scope ops has three admins (alice and bob,
// the team admins, and dave, a scope admin) and a member, carol. With k >
// 1 the policy of (ops, tier) is raised to k (the tier's default ceiling
// and reason rule kept).
func newOps(t *testing.T, tier uint8, k uint8) *team {
	t.Helper()
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	tm.makeAdmin("dave", "ops")
	if k > 1 {
		tm.setK("ops", tier, k)
	}
	return tm
}

// makeAdmin admits name to scope and makes it an admin of the scope.
func (tm *team) makeAdmin(name, scope string) {
	tm.t.Helper()
	tm.admit(name, scope)
	tm.govern("alice", "bob", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: scope, Key: tm.kid(name)}.Marshal()
	})
}

// setK sets the policy k of (scope, tier), keeping the rest of the
// effective policy.
func (tm *team) setK(scope string, tier, k uint8) {
	tm.t.Helper()
	p := tm.cl["alice"].State().Policy(scope, tier)
	tm.govern("alice", "bob", teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: scope, Tier: tier, K: k, Ceiling: p.Ceiling, ReasonRequired: p.ReasonRequired}.Marshal()
	})
}

// put has alice write a new item in ops.
func (tm *team) put(tier items.Tier, secret string) [16]byte {
	tm.t.Helper()
	id, _, err := tm.cl["alice"].PutVersion(ctx(tm.t), "ops", "db password", tier, content(secret), nil, 0)
	if err != nil {
		tm.t.Fatalf("put: %v", err)
	}
	return id
}

// ask has member request item for want; it returns the request id.
func (tm *team) ask(member string, item [16]byte, want time.Duration) [16]byte {
	tm.t.Helper()
	rid, err := tm.cl[member].Request(ctx(tm.t), item, [16]byte{}, want, "deploy")
	if err != nil {
		tm.t.Fatalf("request: %v", err)
	}
	return rid
}

// prepare has admin sync and prepare its approval of request rid from its
// inbox.
func (tm *team) prepare(admin string, rid [16]byte) PendingRequest {
	tm.t.Helper()
	tm.sync(admin)
	for _, b := range tm.cl[admin].Inbox().Requests {
		if pr, err := tm.cl[admin].DecodeRequest(b); err != nil || pr.Request.RequestID != rid {
			continue
		}
		pr, err := tm.cl[admin].PrepareApprove(ctx(tm.t), b)
		if err != nil {
			tm.t.Fatalf("%s prepare approve: %v", admin, err)
		}
		return pr
	}
	tm.t.Fatalf("%s has no request %x", admin, rid)
	return PendingRequest{}
}

// approve has admin approve pr for an hour with uses.
func (tm *team) approve(admin string, pr PendingRequest, uses uint32) items.Approval {
	tm.t.Helper()
	app, err := tm.cl[admin].Approve(ctx(tm.t), pr, time.Hour, uses, items.RightsUse, "ok")
	if err != nil {
		tm.t.Fatalf("%s approve: %v", admin, err)
	}
	return app
}

// use has member use item and checks the secret.
func (tm *team) use(member string, item [16]byte, want string) {
	tm.t.Helper()
	o, err := tm.cl[member].Use(ctx(tm.t), item)
	if err != nil || string(o.Secret) != want {
		tm.t.Fatalf("%s use: %+v %v", member, o, err)
	}
}

// ---- tap: counts a client's dials and frames, and may rewrite answers ----

type tap struct {
	mu    sync.Mutex
	dials int
	sent  []uint16
	// edit, if set, rewrites the answer (typ, body) to a request of type
	// req.
	edit func(req, typ uint16, body []byte) (uint16, []byte)
}

type tapConn struct {
	Conn
	t    *tap
	last uint16
}

func (c *tapConn) WriteFrame(typ uint16, b []byte) error {
	c.t.mu.Lock()
	c.t.sent = append(c.t.sent, typ)
	c.t.mu.Unlock()
	c.last = typ
	return c.Conn.WriteFrame(typ, b)
}

func (c *tapConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	c.t.mu.Lock()
	edit := c.t.edit
	c.t.mu.Unlock()
	if err == nil && edit != nil {
		typ, b = edit(c.last, typ, b)
	}
	return typ, b, err
}

// tap wraps name's dial.
func (tm *team) tap(name string) *tap {
	c := tm.cl[name]
	inner, tp := c.cfg.Dial, &tap{}
	c.cfg.Dial = func(ctx context.Context, addr string, signer crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		tp.mu.Lock()
		tp.dials++
		tp.mu.Unlock()
		conn, err := inner(ctx, addr, signer, node, knock)
		if err != nil {
			return nil, err
		}
		return &tapConn{Conn: conn, t: tp}, nil
	}
	return tp
}

func (tp *tap) setEdit(f func(req, typ uint16, body []byte) (uint16, []byte)) {
	tp.mu.Lock()
	tp.edit = f
	tp.mu.Unlock()
}

func (tp *tap) count(typ uint16) int {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	n := 0
	for _, t := range tp.sent {
		if t == typ {
			n++
		}
	}
	return n
}

func (tp *tap) dialed() int {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return tp.dials
}

// ---- tests ----

// TestTwoAdminApproveAndUse: with k = 2, alice's approval alone is a
// pending grant the member does not see; bob's PrepareApprove on the same
// request shows it (alice, 1 of 2), bob joins it, and the member gets the
// complete grant and opens the item.
func TestTwoAdminApproveAndUse(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	rid := tm.ask("carol", id, time.Hour)
	pa := tm.prepare("alice", rid)
	if pa.Pending != nil || pa.Share.Epoch != 0 {
		t.Fatalf("alice: pending %+v, epoch %d", pa.Pending, pa.Share.Epoch)
	}
	first := tm.approve("alice", pa, 1)
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatalf("the member got a grant of 1 approval of 2: %v", r.Granted)
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("use with a pending grant: %v", err)
	}
	pb := tm.prepare("bob", rid)
	p := pb.Pending
	if p == nil || len(p.Approvals) != 1 || p.Approvals[0].Approver != tm.kid("alice") || p.Need != 2 ||
		p.ID != first.GrantID || p.Uses != 1 || p.NotBefore != first.NotBefore {
		t.Fatalf("bob's prepared request does not show alice's pending approval: %+v", p)
	}
	app := tm.approve("bob", pb, 1)
	if app.Approver != tm.kid("bob") || app.GrantID != first.GrantID || app.NotBefore != first.NotBefore {
		t.Fatalf("bob's approval: %+v", app)
	}
	if r := tm.sync("carol"); len(r.Granted) != 1 || r.Granted[0] != first.GrantID {
		t.Fatalf("the member got %v", r.Granted)
	}
	tm.use("carol", id, "s3cret")
	// The request is answered: a third admin is told so before its prompt.
	if _, err := tm.cl["dave"].PrepareApprove(ctx(t), pb.Signed); err == nil {
		t.Fatal("dave prepared an approval of a complete grant")
	}
}

// TestJoinMismatch: bob's approval with other terms than alice's pending
// one (uses 0 against 1, or edit against use) is refused with ErrMismatch
// before anything is sent.
func TestJoinMismatch(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "x")
	rid := tm.ask("carol", id, time.Hour)
	tm.approve("alice", tm.prepare("alice", rid), 1)
	pb := tm.prepare("bob", rid)
	tp := tm.tap("bob")
	if _, err := tm.cl["bob"].Approve(ctx(t), pb, time.Hour, 0, items.RightsUse, "ok"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("uses 0 against 1: %v", err)
	}
	if _, err := tm.cl["bob"].Approve(ctx(t), pb, time.Hour, 1, items.RightsEdit, "ok"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("edit against use: %v", err)
	}
	if tp.dialed() != 0 || tp.count(proto.TypePostApproval) != 0 {
		t.Fatalf("a refused join sent something: %d dials", tp.dialed())
	}
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatal("the mismatch completed the grant")
	}
	tm.approve("bob", pb, 1) // the matching terms join
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("the matching join did not complete the grant")
	}
}

// TestJoinClampsToCeiling: a joining approval copies the pending grant's
// NotBefore, so a full-ceiling duration an hour later would exceed the
// sensitive ceiling; its NotAfter is held to NotBefore + ceiling, which
// leaves the grant's window (the earliest NotAfter) unchanged.
func TestJoinClampsToCeiling(t *testing.T) {
	tm := newOps(t, teamlog.TierSensitive, 2)
	id := tm.put(items.TierSensitive, "x")
	week := time.Duration(teamlog.SensitiveMaxCeiling) * time.Second
	rid := tm.ask("carol", id, week)
	first, err := tm.cl["alice"].Approve(ctx(t), tm.prepare("alice", rid), week, 0, items.RightsUse, "on call")
	if err != nil {
		t.Fatal(err)
	}
	tm.f.Advance(time.Hour)
	tm.syncAll()
	app, err := tm.cl["bob"].Approve(ctx(t), tm.prepare("bob", rid), week, 0, items.RightsUse, "on call")
	if err != nil {
		t.Fatalf("a full-ceiling join an hour later: %v", err)
	}
	if app.NotBefore != first.NotBefore || app.NotAfter != first.NotAfter {
		t.Fatalf("join window [%d, %d), want [%d, %d)", app.NotBefore, app.NotAfter, first.NotBefore, first.NotAfter)
	}
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no grant")
	}
	tm.use("carol", id, "x")
}

// TestPrepareJoinWithoutInbox: bob's inbox has lost the request; the
// pending grant is listed by PendingGrants (verified, alice's approval),
// and PrepareJoin builds the request from the server's copy, opening the
// member's reason with bob's envelope, so bob can still join.
func TestPrepareJoinWithoutInbox(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	rid := tm.ask("carol", id, time.Hour)
	first := tm.approve("alice", tm.prepare("alice", rid), 1)
	tm.sync("bob")
	tm.cl["bob"].SetInbox(Inbox{})
	gs, err := tm.cl["bob"].PendingGrants(ctx(t))
	if err != nil || len(gs) != 1 {
		t.Fatalf("pending grants: %+v %v", gs, err)
	}
	g := gs[0]
	if g.Mine {
		t.Fatal("bob's listing marks alice's approval as his")
	}
	if g.ID != first.GrantID || g.RequestID != rid || g.Grantee != tm.kid("carol") || g.ItemID != id ||
		len(g.Approvals) != 1 || g.Approvals[0].Approver != tm.kid("alice") || g.Need != 2 {
		t.Fatalf("pending grant: %+v", g)
	}
	pr, err := tm.cl["bob"].PrepareJoin(ctx(t), g.RequestID)
	if err != nil {
		t.Fatalf("prepare join: %v", err)
	}
	if pr.Request.RequestID != rid || pr.Request.Requester != tm.kid("carol") || pr.Name != "carol" || pr.Reason != "deploy" ||
		pr.Pending == nil || pr.Pending.ID != first.GrantID || pr.Version.ItemID != id {
		t.Fatalf("prepared join: %+v", pr)
	}
	tm.approve("bob", pr, 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("the join did not complete the grant")
	}
	tm.use("carol", id, "s3cret")
	if gs, err := tm.cl["bob"].PendingGrants(ctx(t)); err != nil || len(gs) != 0 {
		t.Fatalf("pending grants after completion: %+v %v", gs, err)
	}
	if _, err := tm.cl["bob"].PrepareJoin(ctx(t), rid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("prepare join of a complete grant: %v", err)
	}
	// A member is not shown the scope's pending grants.
	if gs, err := tm.cl["carol"].PendingGrants(ctx(t)); err != nil || len(gs) != 0 {
		t.Fatalf("member's pending grants: %+v %v", gs, err)
	}
}

// TestStuckReported: after dave stops being an admin, ops has 2 admins and
// sensitive k = 2: the tier is stuck. Sync reports it to its admins (not
// to the member), and BuildApproval refuses with ErrStuck before any I/O.
func TestStuckReported(t *testing.T) {
	tm := newOps(t, teamlog.TierSensitive, 2)
	id := tm.put(items.TierSensitive, "x")
	rid := tm.ask("carol", id, time.Hour)
	pr := tm.prepare("alice", rid)
	tm.approve("bob", tm.prepare("bob", rid), 1) // pending: 1 of 2
	if r := tm.sync("alice"); len(r.Stuck) != 0 {
		t.Fatalf("stuck with 3 admins: %+v", r.Stuck)
	}
	tm.govern("alice", "bob", teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("dave")}.Marshal()
	})
	want := teamlog.StuckTier{Scope: "ops", Tier: teamlog.TierSensitive, Admins: 2, K: 2}
	for _, n := range []string{"alice", "bob"} {
		if r := tm.sync(n); len(r.Stuck) != 1 || r.Stuck[0] != want {
			t.Fatalf("%s stuck: %+v", n, r.Stuck)
		}
	}
	for _, n := range []string{"carol", "dave"} {
		if r := tm.sync(n); len(r.Stuck) != 0 {
			t.Fatalf("%s, not an admin of ops, told of %+v", n, r.Stuck)
		}
	}
	tp := tm.tap("alice")
	if _, _, err := tm.cl["alice"].BuildApproval(pr, time.Hour, 1, items.RightsUse, "ok"); !errors.Is(err, ErrStuck) {
		t.Fatalf("build approval on a stuck tier: %v", err)
	}
	if _, err := tm.cl["alice"].Approve(ctx(t), pr, time.Hour, 1, items.RightsUse, "ok"); !errors.Is(err, ErrStuck) {
		t.Fatalf("approve on a stuck tier: %v", err)
	}
	if tp.dialed() != 0 {
		t.Fatalf("%d dials for a refused approval", tp.dialed())
	}
	// Prepare refuses too, so no presence prompt is shown for it.
	if _, err := tm.cl["alice"].PrepareApprove(ctx(t), pr.Signed); !errors.Is(err, ErrStuck) {
		t.Fatalf("prepare approve on a stuck tier: %v", err)
	}
	if _, err := tm.cl["alice"].PrepareJoin(ctx(t), rid); !errors.Is(err, ErrStuck) {
		t.Fatalf("prepare join on a stuck tier: %v", err)
	}
	if tp.count(proto.TypeGetShare) != 0 {
		t.Fatal("a stuck tier was refused only after fetching the share")
	}
	// The pending grant is still listed (for information).
	if gs, err := tm.cl["alice"].PendingGrants(ctx(t)); err != nil || len(gs) != 1 {
		t.Fatalf("pending grants on a stuck tier: %+v %v", gs, err)
	}
}

// TestRejoinOwnApprovalRefused: alice's pending approval is listed as hers
// (Mine) to her and not to bob, and her PrepareApprove or PrepareJoin of
// it is refused (ErrDuplicateApprover) before any prompt; bob can join.
func TestRejoinOwnApprovalRefused(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "x")
	rid := tm.ask("carol", id, time.Hour)
	pa := tm.prepare("alice", rid)
	tm.approve("alice", pa, 1)
	for n, mine := range map[string]bool{"alice": true, "bob": false} {
		gs, err := tm.cl[n].PendingGrants(ctx(t))
		if err != nil || len(gs) != 1 || gs[0].Mine != mine {
			t.Fatalf("%s pending grants: %+v %v", n, gs, err)
		}
	}
	if _, err := tm.cl["alice"].PrepareApprove(ctx(t), pa.Signed); !errors.Is(err, ErrDuplicateApprover) {
		t.Fatalf("alice re-prepares her own pending approval: %v", err)
	}
	if _, err := tm.cl["alice"].PrepareJoin(ctx(t), rid); !errors.Is(err, ErrDuplicateApprover) {
		t.Fatalf("alice re-joins her own pending approval: %v", err)
	}
	tm.approve("bob", tm.prepare("bob", rid), 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no grant")
	}
}

// TestJoinAfterEpochChange (Review Focus 2): alice's approval is pending
// at epoch 0 when an admin is added and the re-share completes epoch 1.
// Bob's approval prepared before the change is refused with the retryable
// ErrEpochChanged; even if the server still served the old pending grant,
// a new PrepareApprove does not offer it, and bob's approval starts a
// fresh grant at epoch 1, which the member sees only once it is complete.
func TestJoinAfterEpochChange(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	rid := tm.ask("carol", id, time.Hour)
	first := tm.approve("alice", tm.prepare("alice", rid), 1)
	stale := tm.prepare("bob", rid)
	if stale.Pending == nil {
		t.Fatal("no pending grant before the change")
	}
	oldView, err := tm.cl["bob"].GetGrant(ctx(t), first.GrantID)
	if err != nil {
		t.Fatal(err)
	}
	tm.makeAdmin("erin", "ops")
	tm.reshareAll("alice", "bob", "dave", "erin")
	_, err = tm.cl["bob"].Approve(ctx(t), stale, time.Hour, 1, items.RightsUse, "ok")
	var se *ServerError
	if !errors.Is(err, ErrEpochChanged) || !errors.As(err, &se) || !se.E.Retryable() {
		t.Fatalf("approval at a superseded epoch: %v", err)
	}
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatal("a half grant was released")
	}
	// A server still serving the epoch-0 pending grant: not offered.
	tp := tm.tap("bob")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGrant {
			return proto.Resp(proto.TypeGetGrant), oldView.Marshal()
		}
		return typ, body
	})
	pr := tm.prepare("bob", rid)
	if pr.Pending != nil || pr.Share.Epoch != 1 {
		t.Fatalf("an epoch-0 pending grant offered at epoch %d: %+v", pr.Share.Epoch, pr.Pending)
	}
	tp.setEdit(nil)
	fresh := tm.approve("bob", tm.prepare("bob", rid), 1)
	if fresh.Epoch != 1 || fresh.GrantID != first.GrantID {
		t.Fatalf("fresh approval: epoch %d, grant %x", fresh.Epoch, fresh.GrantID)
	}
	if r := tm.sync("carol"); len(r.Granted) != 0 {
		t.Fatal("the member got 1 approval of 2")
	}
	// erin joined after the request was sent: it joins from PendingGrants.
	pe, err := tm.cl["erin"].PrepareJoin(ctx(t), rid)
	if err != nil {
		t.Fatalf("erin prepare join: %v", err)
	}
	if pe.Pending == nil || len(pe.Pending.Approvals) != 1 || pe.Pending.Approvals[0].Approver != tm.kid("bob") || pe.Pending.Epoch != 1 {
		t.Fatalf("erin's view of the fresh grant: %+v", pe.Pending)
	}
	tm.approve("erin", pe, 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no grant after the fresh approvals")
	}
	tm.use("carol", id, "s3cret")
}

// TestRaiseKDropsCachedGrant (Review Focus 4): a member's grant of one
// approval stops when k is raised to 2: Sync drops it from the cache and
// lists it in Removed and Rerequest (request again), and Use refuses.
func TestRaiseKDropsCachedGrant(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 1)
	id := tm.put(items.TierStandard, "x")
	tm.grant("carol", "alice", id, time.Hour, 0)
	tm.use("carol", id, "x") // cached parts too
	carol := tm.cl["carol"]
	delete(tm.cl, "carol") // govern syncs every tracked client: carol syncs below
	tm.setK("ops", teamlog.TierStandard, 2)
	tm.cl["carol"] = carol
	r := tm.sync("carol")
	if len(r.Removed) != 1 || len(r.Rerequest) != 1 || r.Rerequest[0] != r.Removed[0] {
		t.Fatalf("after the k raise: removed %v, re-request %v", r.Removed, r.Rerequest)
	}
	if _, ok := tm.cl["carol"].Cache().Get(r.Removed[0]); ok {
		t.Fatal("the grant is still cached")
	}
	if _, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("use after the k raise: %v", err)
	}
}

// TestDescribePolicy: the co-signing admin sees the proposed policy next
// to the current one, field by field, and a weakening is marked (plan 2
// accepts only strengthening, but the text does not rely on it).
func TestDescribePolicy(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 1)
	c, st := tm.cl["alice"], tm.cl["alice"].State()
	desc := func(p teamlog.PolicySet) string {
		p.Header = teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: tm.kid("alice")}
		return c.Describe(st, teamlog.Entry{Kind: teamlog.KindPolicySet, Body: p.Marshal()})
	}
	got := desc(teamlog.PolicySet{Scope: "ops", Tier: teamlog.TierSensitive, K: 2, Ceiling: 86400, ReasonRequired: true})
	for _, w := range []string{`policy for scope "ops", tier sensitive`, "k 1 → 2", "ceiling 7 days → 1 day",
		"reason required → reason required", "3 admins"} {
		if !strings.Contains(got, w) {
			t.Fatalf("%q lacks %q", got, w)
		}
	}
	if strings.Contains(got, "WEAKER") {
		t.Fatalf("a strengthening marked weaker: %q", got)
	}
	// Raising k warns that existing versions keep their exposure until
	// they are re-versioned (final review, Task 12 ruling amended).
	const keep = "older versions keep their exposure until edited (team edit)"
	if !strings.HasSuffix(got, "; "+keep) {
		t.Fatalf("a k raise without the re-version warning: %q", got)
	}
	if got := desc(teamlog.PolicySet{Scope: "ops", Tier: teamlog.TierSensitive, K: 1, Ceiling: 86400, ReasonRequired: true}); strings.Contains(got, keep) {
		t.Fatalf("a change that keeps k warns: %q", got)
	}
	got = desc(teamlog.PolicySet{Scope: "ops", Tier: teamlog.TierStandard, K: 2, Ceiling: 3600})
	for _, w := range []string{"tier standard", "k 1 → 2", "ceiling until revoked → 1 hour", "no reason → no reason"} {
		if !strings.Contains(got, w) {
			t.Fatalf("%q lacks %q", got, w)
		}
	}
	// A weakening on every field is shown as such.
	tm.setK("ops", teamlog.TierSensitive, 2)
	c, st = tm.cl["alice"], tm.cl["alice"].State()
	got = desc(teamlog.PolicySet{Scope: "ops", Tier: teamlog.TierSensitive, K: 1, Ceiling: 0, ReasonRequired: false})
	for _, w := range []string{"k 2 → 1 (WEAKER", "ceiling 7 days → until revoked (WEAKER", "reason required → no reason (WEAKER"} {
		if !strings.Contains(got, w) {
			t.Fatalf("%q lacks %q", got, w)
		}
	}
	if got := c.Describe(nil, teamlog.Entry{Kind: teamlog.KindPolicySet, Body: teamlog.PolicySet{Scope: "ops", Tier: 2, K: 2,
		Ceiling: 60}.Marshal()}); !strings.Contains(got, "NOT CHECKED") || !strings.Contains(got, "1 minute") {
		t.Fatalf("without a state: %q", got)
	}
}

// TestListItemsBornK: ListItems and Items carry each current version's
// epoch-0 K as the server reports it: 1 for a version written while k
// was 1, kept after k is raised and the version re-shared to K 2; 2 for
// a version written after the raise.
func TestListItemsBornK(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 1)
	old := tm.put(items.TierStandard, "s1")
	tm.setK("ops", teamlog.TierStandard, 2)
	tm.reshareAll("alice", "bob", "dave")
	fresh := tm.put(items.TierStandard, "s2")
	l, err := tm.cl["carol"].ListItems(ctx(t))
	if err != nil || len(l) != 2 {
		t.Fatalf("list %+v %v", l, err)
	}
	got := tm.cl["carol"].Items()
	if got[old].BornK != 1 || got[fresh].BornK != 2 {
		t.Fatalf("born K: old %d, fresh %d; want 1 and 2", got[old].BornK, got[fresh].BornK)
	}
}
