package server

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/shamir"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// TestThresholdSequences drives the threshold system on the server (the
// log, policy, share epochs, re-share jobs, requests, threshold grants and
// W) through random sequences of operations by honest and dishonest
// members, and checks after every step the invariants the rulings of plan
// 2 promise:
//
//   - W is released only for a complete grant with max(policy k now, the
//     epoch's K) distinct valid approvals bound to the stored ShareDef of
//     the epoch its approvals name, which is complete and on record; a
//     grant that meets that (and is current, unrevoked, in its window and
//     uses) is released (a complete grant survives a re-share);
//   - a new approval is taken only at the current complete epoch of the
//     current version, by an admin, for someone else, on a tier that is
//     not stuck; a pending grant of an older epoch is never shown or
//     joined (and tick drops it);
//   - once an epoch completes, the store keeps only that epoch's records
//     and no sub-shares of it; older epochs keep their def and senders
//     only, epoch-0 records leave the version file; also after a reopen;
//   - one member's stored requests stay under store.MaxRequestsPerMember,
//     and a request no admin mailbox took is not kept;
//   - an approval for a grant that is complete already creates no second
//     grant, no second notice and no extra approval; a request has at
//     most one complete grant; each W release is one the harness saw;
//   - a_v is never in the server's files.
//
// The rule that nothing outside items.GrantKey combines shares into a_v is
// static (items.TestCombineOnlyInGrantKey scans every non-test file); this
// harness only combines in its own checks.
//
// COFFER_PROP_SEED fixes the first sequence's seed (sequence i uses seed
// + i), COFFER_PROP_CASES the number of sequences (default 4) and
// COFFER_PROP_STEPS the steps of each (default 35). On a failure the seed,
// the step and the last operations are printed; replay with
// COFFER_PROP_SEED=<seed> COFFER_PROP_CASES=1.
func TestThresholdSequences(t *testing.T) {
	seed, cases, steps := seqEnv(t)
	for i := range cases {
		s := seed + uint64(i)
		t.Run(strconv.FormatUint(s, 10), func(t *testing.T) { runSeq(t, s, steps) })
	}
}

func seqEnv(t *testing.T) (seed uint64, cases, steps int) {
	t.Helper()
	seed, cases, steps = mrand.Uint64(), 4, 35
	if s := os.Getenv("COFFER_PROP_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("COFFER_PROP_SEED: %v", err)
		}
		seed = n
	}
	for name, p := range map[string]*int{"COFFER_PROP_CASES": &cases, "COFFER_PROP_STEPS": &steps} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 {
				t.Fatalf("%s: %q", name, s)
			}
			*p = n
		}
	}
	return seed, cases, steps
}

var seqItem = [16]byte{0x5e, 0x9}

// seqGrant is the harness's record of one grant (by id).
type seqGrant struct {
	id, rid   [16]byte
	grantee   *identity.Identity
	v         uint64
	nb        int64
	uses      uint32
	complete  bool // seen complete in the store
	approvals int  // its approval count when it completed
	fetched   int  // W releases the harness saw
}

// seqReq is a request the harness posted.
type seqReq struct {
	rid    [16]byte
	by     *identity.Identity
	stored bool // stored when it was posted
}

// seqRec is an admin's record of an epoch, kept to approve with later (a
// stale one, once the epoch has changed).
type seqRec struct {
	v   uint64
	def items.ShareDef
	rec items.ShareRecord
}

type seq struct {
	t       *testing.T
	f       *fx
	seed    uint64
	step    int
	rng     *mrand.Rand
	k       uint8 // the standard policy k of ops, as the harness applied it
	vers    map[uint64]items.Built
	content map[uint64][]byte
	people  []*identity.Identity // f1, f2, m1..m4
	reqs    []*seqReq
	grants  map[[16]byte]*seqGrant
	order   [][16]byte            // grant ids in the order the harness first saw them
	recs    map[[32]byte][]seqRec // every record an admin was served, oldest first
	ops     []string
	counts  map[string]int
}

func (q *seq) fatalf(format string, a ...any) {
	q.t.Helper()
	last := q.ops[max(0, len(q.ops)-15):]
	q.t.Fatalf("seed %d step %d (replay: COFFER_PROP_SEED=%d COFFER_PROP_CASES=1): %s\nlast operations:\n  %s",
		q.seed, q.step, q.seed, fmt.Sprintf(format, a...), strings.Join(last, "\n  "))
}

func (q *seq) logf(format string, a ...any) {
	q.ops = append(q.ops, fmt.Sprintf("%d: ", q.step)+fmt.Sprintf(format, a...))
}

func (q *seq) name(id *identity.Identity) string {
	for i, n := range []string{"f1", "f2", "m1", "m2", "m3", "m4"} {
		if q.people[i] == id {
			return n
		}
	}
	return "?"
}

func (q *seq) cur() uint64 { return q.f.s.st.CurrentV(seqItem) }

func (q *seq) isAdmin(id *identity.Identity) bool { return q.f.s.isAdminOf(kid(id), "ops") }

func (q *seq) admins() []*identity.Identity {
	var out []*identity.Identity
	for _, id := range q.people {
		if q.isAdmin(id) {
			out = append(out, id)
		}
	}
	return out
}

func (q *seq) members() []*identity.Identity { return q.people[2:] }

func (q *seq) any(ids []*identity.Identity) *identity.Identity { return ids[q.rng.IntN(len(ids))] }

func runSeq(t *testing.T, seed uint64, steps int) {
	f := newFx(t)
	f.team()
	f.addMember(f.m3, "m3", "ops")
	f.addMember(f.m4(), "m4", "ops")
	f.scopeAdmin(f.m1, "ops", true)
	q := &seq{t: t, f: f, seed: seed, rng: mrand.New(mrand.NewPCG(seed, seed^0x5bd1e995)), k: 1,
		vers: map[uint64]items.Built{}, content: map[uint64][]byte{}, people: []*identity.Identity{f.f1, f.f2, f.m1, f.m2, f.m3, f.m4()},
		grants: map[[16]byte]*seqGrant{}, recs: map[[32]byte][]seqRec{}, counts: map[string]int{}}
	if q.rng.IntN(2) == 0 {
		f.setPolicy("ops", items.TierStandard, 2)
		q.k = 2
	}
	f.s.maxHeldRequests = []int{1, MaxHeldRequests, store.MaxRequestsPerMember + 16}[q.rng.IntN(3)]
	q.put()
	q.check()
	type op struct {
		name   string
		weight int
		run    func()
	}
	ops := []op{
		{"request", 5, q.opRequest}, {"approve", 8, q.opApprove}, {"reshare", 5, q.opReshare}, {"fetch", 5, q.opFetch},
		{"add-admin", 2, q.opAddAdmin}, {"remove-admin", 2, q.opRemoveAdmin}, {"raise-k", 1, q.opRaiseK}, {"put", 1, q.opPut},
		{"revoke", 1, q.opRevoke}, {"clock", 2, q.opClock}, {"tick", 1, q.opTick}, {"reopen", 1, q.opReopen}, {"burst", 1, q.opBurst},
	}
	total := 0
	for _, o := range ops {
		total += o.weight
	}
	for q.step = 1; q.step <= steps; q.step++ {
		n := q.rng.IntN(total)
		for _, o := range ops {
			if n < o.weight {
				q.counts[o.name]++
				o.run()
				break
			}
			n -= o.weight
		}
		q.check()
	}
	q.checkNoKeyOnDisk()
	t.Logf("seed %d: %v", seed, q.counts)
}

// ---- operations ----

// put writes the next version as f1 for the scope's admins and k now.
func (q *seq) put() {
	v := q.cur() + 1
	c := make([]byte, 16)
	rand.Read(c)
	b := q.f.newVersion(seqItem, "ops", v, items.TierStandard, c, q.f.f1)
	if _, perr, _ := call(q.t, q.f.s, q.f.sess(q.f.f1), proto.TypePutVersion, q.f.putReq(b, nil)); perr != nil {
		q.fatalf("put version %d: %v", v, perr)
	}
	q.vers[v], q.content[v] = b, c
	q.logf("put v%d (K %d, %d holders)", v, b.Def.K, len(b.Def.Holders))
}

func (q *seq) opPut() { q.put() }

// tryApply appends e as f1 if teamlog accepts it on the clients' view;
// the server may refuse it only by the re-share gate (P2-9).
func (q *seq) tryApply(what string, e teamlog.Entry) bool {
	ns, err := teamlog.Apply(q.f.st, e)
	if err != nil {
		q.logf("%s: refused by teamlog (%v)", what, err)
		return false
	}
	_, perr, _ := call(q.t, q.f.s, q.f.sess(q.f.f1), proto.TypeAppendLog, e.Marshal())
	if perr != nil {
		if perr.Code != proto.CodeReshareFirst {
			q.fatalf("%s: the server refused an entry teamlog accepts: %v", what, perr)
		}
		q.logf("%s: refused by the re-share gate", what)
		return false
	}
	q.f.st = ns
	q.logf("%s: applied", what)
	return true
}

func (q *seq) opAddAdmin() {
	var cands []*identity.Identity
	for _, id := range q.members() {
		if !q.isAdmin(id) {
			cands = append(cands, id)
		}
	}
	if len(cands) == 0 {
		return
	}
	id := q.any(cands)
	q.tryApply("add admin "+q.name(id), q.f.scopeAdminEntry(id, "ops", true))
}

func (q *seq) opRemoveAdmin() {
	var cands []*identity.Identity
	for _, id := range q.members() {
		if q.isAdmin(id) {
			cands = append(cands, id)
		}
	}
	if len(cands) == 0 {
		return
	}
	id := q.any(cands)
	if !q.tryApply("remove admin "+q.name(id), q.f.scopeAdminEntry(id, "ops", false)) && !q.isAdmin(id) {
		q.fatalf("a refused removal was applied")
	}
}

func (q *seq) opRaiseK() {
	p := q.f.st.Policy("ops", uint8(items.TierStandard))
	body := teamlog.PolicySet{Header: q.f.header(), Scope: "ops", Tier: uint8(items.TierStandard), K: p.K + 1, Ceiling: p.Ceiling, ReasonRequired: p.ReasonRequired}
	if q.tryApply(fmt.Sprintf("raise k to %d", p.K+1), mkEntry(teamlog.KindPolicySet, body.Marshal(), q.f.f1, q.f.f2)) {
		q.k = p.K + 1
	}
}

// postRequest posts a request of id for the item; with undelivered, every
// admin delivery fails. It records whether the request is stored.
func (q *seq) postRequest(id *identity.Identity, undelivered bool) *proto.Error {
	var rid [16]byte
	binary.LittleEndian.PutUint64(rid[:8], q.rng.Uint64()) // from the seed: replays pick the same grants
	binary.LittleEndian.PutUint64(rid[8:], q.rng.Uint64())
	if undelivered {
		deliverFail = func([32]byte) bool { return true }
		defer func() { deliverFail = nil }()
	}
	perr := q.f.postRequest(id, seqItem, rid)
	_, _, err := q.f.s.st.Request(rid)
	stored := err == nil
	if perr != nil && stored {
		q.fatalf("a refused request (%v) is stored", perr)
	}
	if undelivered && (perr == nil || stored) {
		q.fatalf("a request no admin mailbox took: %v, stored %v", perr, stored)
	}
	q.reqs = append(q.reqs, &seqReq{rid: rid, by: id, stored: stored})
	return perr
}

func (q *seq) opRequest() {
	id := q.any(q.members())
	undelivered := q.rng.IntN(5) == 0
	perr := q.postRequest(id, undelivered)
	q.logf("request by %s (undelivered %v): %v", q.name(id), undelivered, perr)
}

// opBurst: one member posts past its stored-request cap.
func (q *seq) opBurst() {
	id := q.any(q.members())
	refused := 0
	for range store.MaxRequestsPerMember + 4 {
		if q.postRequest(id, false) != nil {
			refused++
		}
	}
	q.logf("burst of %d requests by %s: %d refused", store.MaxRequestsPerMember+4, q.name(id), refused)
	if refused == 0 {
		q.fatalf("a burst past the per-member cap was all accepted")
	}
}

// record is admin id's record of the current complete epoch of the
// current version (GetShare), or with stale one it was served before (of
// an older epoch or version, if it has one: an approval built on it must
// be refused).
func (q *seq) record(id *identity.Identity, stale bool) (seqRec, bool) {
	if stale {
		v := q.cur()
		e, _ := q.f.s.st.ShareEpoch(seqItem, v)
		var old []seqRec
		for _, r := range q.recs[kid(id)] {
			if r.v != v || r.def.Epoch != e {
				old = append(old, r)
			}
		}
		if len(old) > 0 {
			return old[q.rng.IntN(len(old))], true
		}
	}
	ms, perr := q.f.getShare(id, seqItem)
	if perr != nil {
		return seqRec{}, false
	}
	def, err := items.UnmarshalShareDef(ms.Def)
	if err != nil {
		q.fatalf("share def: %v", err)
	}
	sr, _ := wire.UnmarshalSigned(ms.Share)
	rec, err := items.UnmarshalShareRecord(sr.Body)
	if err != nil {
		q.fatalf("share record: %v", err)
	}
	r := seqRec{v: def.V, def: def, rec: rec}
	if h := q.recs[kid(id)]; len(h) == 0 || h[len(h)-1].v != r.v || h[len(h)-1].def.Epoch != r.def.Epoch {
		q.recs[kid(id)] = append(h, r)
	}
	return r, true
}

// forged is a non-admin's approval with filler for the share it does not
// hold (a modified client), naming the current epoch and def.
func (q *seq) forged(signer, grantee *identity.Identity, rid [16]byte, v uint64, nb, na int64, uses uint32) wire.Signed {
	e, defB, err := q.f.s.st.CurrentDef(seqItem, v)
	if err != nil {
		q.fatalf("current def: %v", err)
	}
	def, _ := items.UnmarshalShareDef(defB)
	share, _ := identity.SealTo(grantee.Public().Enc, "x", make([]byte, 33))
	app := items.Approval{GrantID: items.GrantIDFor(testTeam, rid, seqItem, kid(grantee), v), RequestID: rid, TeamID: testTeam,
		ItemID: seqItem, V: v, Tier: items.TierStandard, Scope: "ops", Grantee: kid(grantee), Epoch: e, K: def.K, DefHash: def.Hash(),
		NotBefore: nb, NotAfter: na, Uses: uses, Rights: items.RightsUse, Approver: kid(signer), ShareToGrantee: share}
	return wire.Sign(signer.Sign, items.DomainApproval, app.Marshal())
}

// opApprove: someone approves a request the harness posted. Four times in
// seven it is an honest approval: a request still stored, by an admin who
// is not the requester, with its current record (often a join of a pending
// grant). Once in seven the same, but with a record the admin was served
// before (of an older epoch or version) when it has one. Once in seven an
// admin who did not approve it approves a complete grant. Once in seven
// anything goes: a request dropped already, the grantee itself, an admin
// with an old record, or a non-admin with a forged approval.
func (q *seq) opApprove() {
	if len(q.reqs) == 0 {
		return
	}
	mode := q.rng.IntN(7) // 0–3 honest, 4 stale record, 5 a complete grant, 6 anything
	honest, stale := mode < 4, mode == 4
	r := q.reqs[q.rng.IntN(len(q.reqs))]
	approver := q.any(q.people)
	if mode < 5 {
		var stored []*seqReq
		for _, r := range q.reqs {
			if _, _, err := q.f.s.st.Request(r.rid); err == nil {
				stored = append(stored, r)
			}
		}
		if len(stored) == 0 {
			return
		}
		r = stored[q.rng.IntN(len(stored))]
		// Two times in three, join a pending grant of the current version.
		var joins []*seqReq
		for _, sr := range stored {
			gid := items.GrantIDFor(testTeam, sr.rid, seqItem, kid(sr.by), q.cur())
			if g, ok := q.storedGrant(gid); ok && !g.Complete {
				joins = append(joins, sr)
			}
		}
		if len(joins) > 0 && q.rng.IntN(3) != 0 && !stale {
			r = joins[q.rng.IntN(len(joins))]
		}
		var cands []*identity.Identity
		for _, id := range q.admins() {
			if id != r.by {
				cands = append(cands, id)
			}
		}
		approver = q.any(cands)
	}
	if mode == 5 && !q.completeTarget(&r, &approver) {
		return
	}
	v := q.cur()
	gid := items.GrantIDFor(testTeam, r.rid, seqItem, kid(r.by), v)
	now := q.f.clk.Now()
	nb, uses := now.Add(-time.Minute).Unix(), uint32(q.rng.IntN(3))
	if g, ok := q.grants[gid]; ok {
		nb, uses = g.nb, g.uses // a join copies the grant's terms
	}
	na := now.Add(time.Duration(1+q.rng.IntN(3)) * time.Hour).Unix()

	var signed wire.Signed
	var what string
	rec, ok := q.record(approver, mode == 4 || mode == 6)
	switch {
	case ok:
		ver := q.vers[rec.v].Version
		s, err := items.Approve(ver, rec.def, rec.rec, approver, r.by.Public(), items.Approval{RequestID: r.rid, NotBefore: nb, NotAfter: na, Uses: uses, Rights: items.RightsUse})
		if err != nil {
			q.fatalf("approve: %v", err)
		}
		signed, what = s, fmt.Sprintf("v%d epoch %d", rec.v, rec.def.Epoch)
	case !q.isAdmin(approver):
		signed, what = q.forged(approver, r.by, r.rid, v, nb, na, uses), "forged"
	default:
		q.logf("approve by %s: no record of the current epoch yet", q.name(approver))
		return
	}
	app, _ := items.UnmarshalApproval(signed.Body)
	epoch, _ := q.f.s.st.ShareEpoch(seqItem, v)
	approvable := q.f.s.cur.Approvable("ops", uint8(items.TierStandard))
	before, haveBefore := q.storedGrant(app.GrantID)
	perr := q.postApproval(approver, signed)
	q.logf("approve %x for %s by %s (%s, uses %d): %v", app.GrantID[:3], q.name(r.by), q.name(approver), what, uses, perr)
	after, haveAfter := q.storedGrant(app.GrantID)
	repeat := haveBefore && slices.ContainsFunc(before.Approvals, func(a store.StoredApproval) bool { return bytes.Equal(a.Signed, signed.Marshal()) })
	if haveBefore && before.Complete {
		// An approval for a grant that is complete already.
		if perr == nil && !repeat {
			q.fatalf("a new approval for a complete grant was accepted")
		}
		if !haveAfter || len(after.Approvals) != len(before.Approvals) || !after.Complete {
			q.fatalf("an approval for a complete grant changed it: %d → %d approvals", len(before.Approvals), len(after.Approvals))
		}
	}
	if perr != nil && honest {
		q.counts[fmt.Sprintf("~honest approval refused: code %d", perr.Code)]++
	}
	if perr != nil || repeat {
		return
	}
	switch {
	case !q.isAdmin(approver):
		q.fatalf("an approval by a non-admin was accepted")
	case approver == r.by:
		q.fatalf("a self-approval was accepted")
	case app.V != v || app.Epoch != epoch:
		q.fatalf("an approval of v%d epoch %d was accepted; the current ones are v%d epoch %d", app.V, app.Epoch, v, epoch)
	case !approvable:
		q.fatalf("an approval on a stuck tier was accepted")
	case !haveAfter:
		q.fatalf("an accepted approval is not stored")
	}
	g := q.grants[app.GrantID]
	if g == nil {
		g = &seqGrant{id: app.GrantID, rid: r.rid, grantee: r.by, v: v, nb: nb, uses: uses}
		q.grants[app.GrantID] = g
		q.order = append(q.order, app.GrantID)
	}
	q.counts["=approval accepted"]++
	fresh := len(after.Approvals) == 1
	if haveBefore && !fresh && len(after.Approvals) != len(before.Approvals)+1 {
		q.fatalf("a join took the grant from %d to %d approvals", len(before.Approvals), len(after.Approvals))
	}
	if fresh {
		g.nb, g.uses = nb, uses // a first approval (a stale pending grant is dropped first) sets the terms
	}
}

// completeTarget points r at the request of a complete grant of the
// current version and approver at an admin who is neither its grantee nor
// one of its approvers (false: there is none).
func (q *seq) completeTarget(r **seqReq, approver **identity.Identity) bool {
	for _, id := range q.shuffledIDs(q.order) {
		g := q.grants[id]
		sg, ok := q.storedGrant(id)
		if !ok || !sg.Complete || sg.V != q.cur() {
			continue
		}
		signed := map[[32]byte]bool{}
		for _, a := range sg.Approvals {
			if s, err := wire.UnmarshalSigned(a.Signed); err == nil {
				signed[s.Signer] = true
			}
		}
		var cands []*identity.Identity
		for _, a := range q.admins() {
			if a != g.grantee && !signed[kid(a)] {
				cands = append(cands, a)
			}
		}
		if len(cands) == 0 {
			continue
		}
		for _, sr := range q.reqs {
			if sr.rid == g.rid {
				*r, *approver = sr, q.any(cands)
				return true
			}
		}
	}
	return false
}

func (q *seq) postApproval(by *identity.Identity, s wire.Signed) *proto.Error {
	_, perr, _ := call(q.t, q.f.s, q.f.sess(by), proto.TypePostApproval, proto.Reasoned{Signed: s.Marshal()}.Marshal())
	return perr
}

func (q *seq) storedGrant(id [16]byte) (store.Grant, bool) {
	g, err := q.f.s.st.Grant(id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Grant{}, false
	}
	if err != nil {
		q.fatalf("grant: %v", err)
	}
	return g, true
}

// opReshare: one participant with a job of the current version does its
// next part (send, or derive and post); now and then the job runs to the
// end.
func (q *seq) opReshare() {
	f := q.f
	all := q.rng.IntN(2) == 0
	for range 12 {
		did := false
		for _, id := range q.shuffled(f.everyone()) {
			j, ok := f.jobFor(id, seqItem)
			if !ok || j.to.V != q.cur() {
				continue
			}
			switch {
			case j.MustSend:
				_, rec := f.myRecord(id, seqItem)
				body := f.subShareBody(id, q.vers[j.to.V], j, rec)
				if _, perr, _ := call(q.t, f.s, f.sess(id), proto.TypePostSubShares, body); perr != nil {
					q.fatalf("%s's sub-shares for epoch %d: %v", q.name(id), j.to.Epoch, perr)
				}
				q.logf("%s sends for epoch %d", q.name(id), j.to.Epoch)
			case j.MustDerive:
				s := f.derived(id, q.vers[j.to.V], j)
				if _, perr, _ := call(q.t, f.s, f.sess(id), proto.TypePostShare, shareBody(s)); perr != nil {
					q.fatalf("%s's record of epoch %d: %v", q.name(id), j.to.Epoch, perr)
				}
				e, _ := f.s.st.ShareEpoch(seqItem, j.to.V)
				if e == j.to.Epoch {
					q.counts["=epoch completed"]++
				}
				q.logf("%s derives epoch %d (current %d)", q.name(id), j.to.Epoch, e)
			default:
				continue
			}
			did = true
			break
		}
		if !did || !all {
			return
		}
	}
}

func (q *seq) shuffledIDs(ids [][16]byte) [][16]byte {
	out := slices.Clone(ids)
	q.rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func (q *seq) shuffled(ids []*identity.Identity) []*identity.Identity {
	out := slices.Clone(ids)
	q.rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// releasable is the harness's own reading of the W rule for grant g now:
// complete, not revoked, of the current version, with uses left, valid on
// the current state with at least max(k, K) distinct approvers, and bound
// to the stored def of its epoch, which is complete and on record.
func (q *seq) releasable(g store.Grant) (bool, string) {
	if !g.Complete || g.Revoked {
		return false, "not complete, or revoked"
	}
	if g.V != q.cur() {
		return false, "superseded version"
	}
	apps, err := signedApprovals(g)
	if err != nil {
		q.fatalf("approvals: %v", err)
	}
	first, _ := items.UnmarshalApproval(apps[0].Body)
	if first.Uses != 0 && g.Uses >= first.Uses {
		return false, "no uses left"
	}
	ver := q.vers[g.V].Version
	ig, err := items.ValidGrant(q.f.s.cur, ver, apps, q.f.clk.Now())
	if err != nil {
		return false, err.Error()
	}
	cur, _ := q.f.s.st.ShareEpoch(seqItem, g.V)
	defB, err := q.f.s.st.EpochDef(seqItem, g.V, ig.Epoch)
	if err != nil || ig.Epoch > cur {
		return false, fmt.Sprintf("epoch %d (current %d) not on record: %v", ig.Epoch, cur, err)
	}
	def, err := items.UnmarshalShareDef(defB)
	if err != nil {
		q.fatalf("def: %v", err)
	}
	if err := items.CheckGrantDef(ver, def, ig); err != nil {
		return false, err.Error()
	}
	signers := map[[32]byte]bool{}
	for _, a := range apps {
		signers[a.Signer] = true
	}
	if need := int(max(q.k, def.K)); len(signers) < need {
		return false, fmt.Sprintf("%d approvers of %d needed", len(signers), need)
	}
	return true, ""
}

// opFetch: a grantee (or now and then someone else) fetches W of a grant
// the harness knows. The release must match the harness's reading of the
// rule; a released W must open the version with the grant's shares.
func (q *seq) opFetch() {
	if len(q.grants) == 0 {
		return
	}
	ids := q.order
	g := q.grants[ids[q.rng.IntN(len(ids))]]
	if q.rng.IntN(3) != 0 { // mostly a complete grant
		for _, id := range q.shuffledIDs(ids) {
			if q.grants[id].complete {
				g = q.grants[id]
				break
			}
		}
	}
	who := g.grantee
	if q.rng.IntN(6) == 0 {
		who = q.any(q.people)
	}
	sg, have := q.storedGrant(g.id)
	want, why := false, "no such grant"
	if have {
		want, why = q.releasable(sg)
	}
	want = want && who == g.grantee
	sealed, perr := q.f.fetchW(who, g.id)
	q.logf("fetch %x by %s: %v (expected %v: %s)", g.id[:3], q.name(who), perr, want, why)
	if (perr == nil) != want {
		q.fatalf("fetch %x by %s: released %v, expected %v (%s)", g.id[:3], q.name(who), perr == nil, want, why)
	}
	if perr != nil {
		return
	}
	g.fetched++
	q.counts["=W released"]++
	apps, _ := signedApprovals(sg)
	ver := q.vers[g.v].Version
	ig, err := items.ValidGrant(q.f.s.cur, ver, apps, q.f.clk.Now())
	if err != nil {
		q.fatalf("released W for a grant ValidGrant refuses: %v", err)
	}
	w, err := who.Open(proto.InfoW, sealed)
	if err != nil {
		q.fatalf("W not sealed to the grantee: %v", err)
	}
	defer secmem.Wipe(w)
	a, err := items.GrantKey(ver, ig, who)
	if err != nil {
		q.fatalf("grant key: %v", err)
	}
	defer secmem.Wipe(a)
	got, err := items.OpenVersion(ver, a, w)
	if err != nil || !bytes.Equal(got, q.content[g.v]) {
		q.fatalf("a released grant does not open v%d: %v", g.v, err)
	}
}

func (q *seq) opRevoke() {
	for _, id := range q.shuffledIDs(q.order) {
		if sg, ok := q.storedGrant(id); ok && sg.Complete && !sg.Revoked {
			_, perr, _ := call(q.t, q.f.s, q.f.sess(q.f.f1), proto.TypeRevoke, proto.GrantID{ID: id}.Marshal())
			q.logf("revoke %x: %v", id[:3], perr)
			if perr != nil {
				q.fatalf("revoke: %v", perr)
			}
			return
		}
	}
}

func (q *seq) opClock() {
	d := []time.Duration{time.Minute, 30 * time.Minute, 2 * time.Hour, 8 * 24 * time.Hour}[q.rng.IntN(4)]
	if d > 2*time.Hour && q.rng.IntN(3) != 0 {
		d = time.Hour
	}
	q.f.clk.Add(d)
	q.logf("clock +%v", d)
}

func (q *seq) opTick() {
	q.f.s.Tick()
	q.logf("tick")
	now := q.f.clk.Now()
	for _, g := range q.f.s.st.PendingGrants() {
		if q.f.s.pendingStale(g, now) {
			q.fatalf("a stale pending grant %x (epoch %d) is still stored after a tick", g.ID[:3], g.Epoch)
		}
	}
}

func (q *seq) opReopen() {
	q.f.reopen()
	q.logf("reopen")
}

// ---- invariants ----

func (q *seq) check() {
	q.t.Helper()
	if k := q.f.s.cur.Policy("ops", uint8(items.TierStandard)).K; k != q.k {
		q.fatalf("policy k %d, the harness applied %d", k, q.k)
	}
	for v := uint64(1); v <= q.cur(); v++ {
		q.checkEpochs(v)
	}
	q.checkPending()
	q.checkGrants()
	q.checkRequests()
}

// checkEpochs: retention of version v's share epochs, on disk and through
// the store.
func (q *seq) checkEpochs(v uint64) {
	st := q.f.s.st
	c, err := st.ShareEpoch(seqItem, v)
	if err != nil {
		q.fatalf("share epoch of v%d: %v", v, err)
	}
	prog, _, inProg := st.InProgress(seqItem, v)
	sv, err := st.GetVersion(seqItem, v)
	if err != nil {
		q.fatalf("version %d: %v", v, err)
	}
	wipe(sv.W)
	if c > 0 && len(sv.Shares) != 0 {
		q.fatalf("v%d: %d epoch-0 records kept at epoch %d", v, len(sv.Shares), c)
	}
	for _, id := range q.people {
		for e := uint32(0); e < c; e++ {
			if _, _, err := st.ShareRecord(seqItem, v, e, kid(id)); !errors.Is(err, store.ErrNotFound) {
				q.fatalf("v%d: a record of old epoch %d is served: %v", v, e, err)
			}
		}
	}
	dir := filepath.Join(q.f.dir, "epochs", hex.EncodeToString(seqItem[:]), fmt.Sprintf("%020d", v))
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if c > 0 {
			q.fatalf("v%d: epoch %d complete with no epoch directory", v, c)
		}
		return
	}
	if err != nil {
		q.fatalf("read %s: %v", dir, err)
	}
	for _, d := range ents {
		rest, ok := strings.CutPrefix(d.Name(), "e-")
		if !ok {
			continue
		}
		e, err := strconv.ParseUint(rest, 10, 32)
		if err != nil {
			q.fatalf("epoch dir %s", d.Name())
		}
		files, err := os.ReadDir(filepath.Join(dir, d.Name()))
		if err != nil {
			q.fatalf("read epoch %d: %v", e, err)
		}
		for _, fl := range files {
			n := fl.Name()
			switch {
			case uint32(e) < c && n != "def" && n != "senders":
				q.fatalf("v%d: old epoch %d (current %d) keeps %s", v, e, c, n)
			case uint32(e) == c && strings.HasPrefix(n, "s-"):
				q.fatalf("v%d: the complete epoch %d keeps sub-shares (%s)", v, e, n)
			}
		}
		if uint32(e) > c && (!inProg || uint32(e) != prog) {
			q.fatalf("v%d: epoch directory %d above current %d is not the epoch in progress (%d, %v)", v, e, c, prog, inProg)
		}
	}
}

// checkPending: no admin is shown, and nobody is served, a pending grant
// of a version or share epoch that is no longer current.
func (q *seq) checkPending() {
	v := q.cur()
	e, _ := q.f.s.st.ShareEpoch(seqItem, v)
	for _, id := range q.admins() {
		for _, p := range q.f.pendingGrants(id) {
			if p.V != v || p.Epoch != e {
				q.fatalf("%s is shown a pending grant of v%d epoch %d (current v%d epoch %d)", q.name(id), p.V, p.Epoch, v, e)
			}
		}
	}
	for id, g := range q.grants {
		sg, ok := q.storedGrant(id)
		if !ok || sg.Complete || (sg.V == v && sg.Epoch == e) {
			continue
		}
		for _, who := range []*identity.Identity{q.f.f1, g.grantee} {
			if _, perr := q.f.getGrant(who, id); perr == nil {
				q.fatalf("a pending grant of v%d epoch %d is served (current v%d epoch %d)", sg.V, sg.Epoch, v, e)
			}
		}
	}
}

// grantMails counts the MailGrant notices for grant id held for member,
// in the mailbox and in the outbox.
func (q *seq) grantMails(member [32]byte, id [16]byte) (mail, out int) {
	ms, err := q.f.s.st.Mailbox(member, 0, 1<<20, 1<<30)
	if err != nil {
		q.fatalf("mailbox: %v", err)
	}
	for _, m := range ms {
		if m.Kind == proto.MailGrant && bytes.Equal(m.Body, id[:]) {
			mail++
		}
	}
	outs, err := q.f.s.st.Outbox()
	if err != nil {
		q.fatalf("outbox: %v", err)
	}
	for _, o := range outs {
		if o.Member == member && o.Kind == proto.MailGrant && o.Tag == id {
			out++
		}
	}
	return mail, out
}

// checkGrants: a complete grant stays complete with the approvals it
// completed with and one notice; a pending one sends none; a request has
// at most one complete grant; every release is one the harness made.
func (q *seq) checkGrants() {
	completeBy := map[[16]byte]int{}
	for id, g := range q.grants {
		sg, ok := q.storedGrant(id)
		if g.complete && (!ok || !sg.Complete || len(sg.Approvals) != g.approvals) {
			q.fatalf("complete grant %x changed: stored %v, %d approvals (had %d)", id[:3], ok, len(sg.Approvals), g.approvals)
		}
		if !ok {
			continue
		}
		if sg.Complete && !g.complete {
			g.complete, g.approvals = true, len(sg.Approvals)
			q.counts["=grant completed"]++
		}
		mail, out := q.grantMails(kid(g.grantee), id)
		switch {
		case mail > 1 || out > 1 || (mail == 1 && out == 1):
			q.fatalf("grant %x: %d notices and %d queued", id[:3], mail, out)
		case sg.Complete && mail+out != 1:
			q.fatalf("complete grant %x has no notice", id[:3])
		case !sg.Complete && mail+out != 0:
			q.fatalf("pending grant %x sent a notice", id[:3])
		}
		if sg.Complete {
			completeBy[sg.RequestID]++
			if completeBy[sg.RequestID] > 1 {
				q.fatalf("request %x has two complete grants", sg.RequestID[:3])
			}
		}
		rs, err := q.f.s.st.Releases(id)
		if err != nil {
			q.fatalf("releases: %v", err)
		}
		if len(rs) != g.fetched || (g.uses != 0 && g.fetched > int(g.uses)) {
			q.fatalf("grant %x: %d releases recorded, the harness saw %d (uses %d)", id[:3], len(rs), g.fetched, g.uses)
		}
	}
}

// checkRequests: per member, the stored requests stay under the cap; a
// request refused when posted is not stored.
func (q *seq) checkRequests() {
	per := map[[32]byte]int{}
	for _, r := range q.reqs {
		_, _, err := q.f.s.st.Request(r.rid)
		if err == nil {
			if !r.stored {
				q.fatalf("a request refused when posted is stored")
			}
			per[kid(r.by)]++
		}
	}
	for id, n := range per {
		if n > store.MaxRequestsPerMember {
			q.fatalf("member %x holds %d stored requests", id[:3], n)
		}
	}
}

// checkNoKeyOnDisk: a_v of the current version, combined here from the
// current epoch's holders' shares, is in no file of the server.
func (q *seq) checkNoKeyOnDisk() {
	v := q.cur()
	_, defB, err := q.f.s.st.CurrentDef(seqItem, v)
	if err != nil {
		q.fatalf("current def: %v", err)
	}
	def, _ := items.UnmarshalShareDef(defB)
	var shares [][]byte
	for _, id := range q.people {
		if len(shares) == int(def.K) {
			break
		}
		ms, perr := q.f.getShare(id, seqItem)
		if perr != nil {
			continue
		}
		sr, _ := wire.UnmarshalSigned(ms.Share)
		rec, _ := items.UnmarshalShareRecord(sr.Body)
		s, err := items.ShareOf(q.vers[v].Version, def, rec, id)
		if err != nil {
			q.fatalf("share: %v", err)
		}
		defer secmem.Wipe(s)
		shares = append(shares, s)
	}
	if len(shares) < int(def.K) {
		q.fatalf("%d holders' shares of %d", len(shares), def.K)
	}
	a, err := shamir.Combine(shares)
	if err != nil {
		q.fatalf("combine: %v", err)
	}
	defer secmem.Wipe(a)
	if got, err := items.OpenVersion(q.vers[v].Version, a, q.vers[v].Version.W); err != nil || !bytes.Equal(got, q.content[v]) {
		q.fatalf("the combined key does not open v%d: %v", v, err)
	}
	files := 0
	err = filepath.WalkDir(q.f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "store.lock" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		if bytes.Contains(b, a) {
			q.fatalf("%s holds a_v", p)
		}
		return nil
	})
	if err != nil || files == 0 {
		q.fatalf("walk: %v (%d files)", err, files)
	}
}
