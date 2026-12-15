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
//     uses) is released (a complete grant survives a re-share). The
//     harness computes the binding from the approvals' raw fields
//     (releasable, bound), using items.ValidPending only for each
//     approval's validity, and fails if the product's check
//     (ValidGrant, the stored def, CheckGrantDef) disagrees;
//   - a new approval is taken only at the current complete epoch of the
//     current version, by an admin, for someone else, on a tier that is
//     not stuck; a pending grant of an older epoch is never shown or
//     joined (and tick drops it);
//   - once an epoch completes, the store keeps only that epoch's records
//     and no sub-shares of it; older epochs keep their def and senders
//     only, epoch-0 records leave the version file; also after a reopen;
//   - one member's stored requests stay under store.MaxRequestsPerMember,
//     and a request no admin mailbox took is not kept; a burst that no
//     mailbox cap limits fills exactly that cap and is refused by it;
//   - an approval for a grant that is complete already creates no second
//     grant, no second notice and no extra approval; a request has at
//     most one complete grant; each W release is one the harness saw;
//   - a_v of no version is in the server's files (after every step).
//
// The rule that nothing outside items.GrantKey combines shares into a_v is
// static (items.TestCombineOnlyInGrantKey scans every non-test file); this
// harness only combines in its own checks.
//
// The checks above hold vacuously in a run that never reaches the states
// they are about, so a run of more than one sequence must reach each
// state of seqCovered at least once, summed over its sequences. The
// generator leans that way: honest approvals post a request when none is
// stored, most grants are unlimited, removals mostly keep the tier
// unstuck, opChurn re-shares while a grant is live, and the step after a
// grant or an epoch completes is a fetch.
//
// COFFER_PROP_SEED sets the first sequence's seed (sequence i uses seed +
// i; default seqDefaultSeed, fixed, so a default run is the same run each
// time; "random" draws one), COFFER_PROP_CASES the number of sequences
// (default 4) and COFFER_PROP_STEPS the steps of each (default 40). On a
// failure the seed, the step and the last operations are printed; replay
// with COFFER_PROP_SEED=<seed> COFFER_PROP_CASES=1 (one sequence: the
// coverage is logged, not required).
func TestThresholdSequences(t *testing.T) {
	seed, cases, steps := seqEnv(t)
	total := map[string]int{}
	for i := range cases {
		s := seed + uint64(i)
		t.Run(strconv.FormatUint(s, 10), func(t *testing.T) {
			for k, n := range runSeq(t, s, steps) {
				total[k] += n
			}
		})
	}
	t.Logf("seeds %d..%d, %d steps each: %v", seed, seed+uint64(cases)-1, steps, total)
	if t.Failed() || cases == 1 {
		return
	}
	for _, c := range seqCovered {
		if total[c] == 0 {
			t.Errorf("no sequence of seeds %d..%d reached %q: the invariants about it were not exercised; raise COFFER_PROP_CASES or COFFER_PROP_STEPS, or bias the generator", seed, seed+uint64(cases)-1, c)
		}
	}
}

// seqDefaultSeed is the first seed of a default run: fixed, and checked to
// reach every state of seqCovered at the default cases and steps.
const seqDefaultSeed = 1

// seqCovered are the counters a run must reach (TestThresholdSequences).
var seqCovered = []string{
	cApproval,         // an approval is accepted
	cGrantComplete,    // a grant completes
	cEpochComplete,    // a re-share completes an epoch
	cRelease,          // W is released
	cReleaseOld,       // W is released for a grant of an epoch before the current one
	cStaleRefused,     // an approval of a stale record (an older epoch) is refused
	cStoreRequestsCap, // a burst is refused by store.MaxRequestsPerMember
}

const (
	cApproval         = "=approval accepted"
	cGrantComplete    = "=grant completed"
	cEpochComplete    = "=epoch completed"
	cRelease          = "=W released"
	cReleaseOld       = "=W released after a re-share"
	cStaleRefused     = "=stale-epoch approval refused"
	cStoreRequestsCap = "=burst capped by the store"
)

func seqEnv(t *testing.T) (seed uint64, cases, steps int) {
	t.Helper()
	seed, cases, steps = seqDefaultSeed, 4, 40
	if s := os.Getenv("COFFER_PROP_SEED"); s == "random" {
		seed = mrand.Uint64()
	} else if s != "" {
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
	keys    map[uint64][]byte     // a_v of each version, combined by the harness (checkNoKeyOnDisk)
	scanned map[string]fileStamp  // the files checkNoKeyOnDisk read, as they were then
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

// runSeq runs one sequence and returns its counters.
func runSeq(t *testing.T, seed uint64, steps int) map[string]int {
	f := newFx(t)
	f.team()
	f.addMember(f.m3, "m3", "ops")
	f.addMember(f.m4(), "m4", "ops")
	f.scopeAdmin(f.m1, "ops", true)
	q := &seq{t: t, f: f, seed: seed, rng: mrand.New(mrand.NewPCG(seed, seed^0x5bd1e995)), k: 1,
		vers: map[uint64]items.Built{}, content: map[uint64][]byte{}, people: []*identity.Identity{f.f1, f.f2, f.m1, f.m2, f.m3, f.m4()},
		grants: map[[16]byte]*seqGrant{}, recs: map[[32]byte][]seqRec{}, keys: map[uint64][]byte{}, scanned: map[string]fileStamp{}, counts: map[string]int{}}
	t.Cleanup(func() {
		for _, a := range q.keys {
			secmem.Wipe(a)
		}
	})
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
		{"add-admin", 3, q.opAddAdmin}, {"remove-admin", 3, q.opRemoveAdmin}, {"raise-k", 1, q.opRaiseK}, {"put", 1, q.opPut},
		{"revoke", 1, q.opRevoke}, {"clock", 2, q.opClock}, {"tick", 1, q.opTick}, {"reopen", 1, q.opReopen}, {"burst", 1, q.opBurst},
		{"churn", 2, q.opChurn},
	}
	total := 0
	for _, o := range ops {
		total += o.weight
	}
	follow := false
	for q.step = 1; q.step <= steps; q.step++ {
		grants, epochs := q.counts[cGrantComplete], q.counts[cEpochComplete]
		if follow {
			// The step after a grant or an epoch completes is a fetch
			// (of a grant of an older epoch, if there is one): the
			// releases the rules are about follow those two states.
			q.counts["fetch (follow-up)"]++
			q.fetch(true, true)
		} else {
			n := q.rng.IntN(total)
			for _, o := range ops {
				if n < o.weight {
					q.counts[o.name]++
					o.run()
					break
				}
				n -= o.weight
			}
		}
		q.check()
		follow = !follow && (q.counts[cGrantComplete] > grants || q.counts[cEpochComplete] > epochs)
	}
	t.Logf("seed %d: %v", seed, q.counts)
	return q.counts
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
	// Mostly keep the tier unstuck (k+1 admins): approvals and grants,
	// which the release rules are about, need it.
	if len(q.admins()) <= int(q.k)+1 && q.rng.IntN(4) != 0 {
		q.logf("remove admin %s: skipped (the tier would be stuck)", q.name(id))
		return
	}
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
	burst := store.MaxRequestsPerMember + 4
	// Mostly, lift the mailbox cap for the rest of the sequence, so
	// that the store's per-member cap is what refuses.
	if q.f.s.maxHeldRequests <= store.MaxRequestsPerMember && q.rng.IntN(4) != 0 {
		q.f.s.maxHeldRequests = MaxMailbox
		q.logf("mailbox cap of one member's requests lifted to %d", MaxMailbox)
	}
	// The store's cap refuses (and alone) when no admin's mailbox can
	// reach its cap of id's requests during the burst.
	storeCap := true
	for _, a := range q.admins() {
		if q.f.s.st.HeldFrom(kid(a), kid(id))+burst > q.f.s.maxHeldRequests {
			storeCap = false
		}
	}
	refused, capped := 0, 0
	for range burst {
		perr := q.postRequest(id, false)
		if perr == nil {
			continue
		}
		refused++
		if perr.Code == proto.CodeFull && strings.Contains(perr.Msg, "requests waiting already") {
			capped++
		} else if storeCap {
			q.fatalf("a request of the burst was refused by something else than the store's cap: %v", perr)
		}
	}
	q.logf("burst of %d requests by %s (store cap %v): %d refused, %d by the store's per-member cap", burst, q.name(id), storeCap, refused, capped)
	if refused == 0 {
		q.fatalf("a burst past the per-member cap was all accepted")
	}
	if !storeCap {
		return
	}
	if n := q.storedBy(id); n != store.MaxRequestsPerMember || capped == 0 {
		q.fatalf("after a burst under the store's cap, %s holds %d stored requests (cap %d), %d refused by it", q.name(id), n, store.MaxRequestsPerMember, capped)
	}
	q.counts[cStoreRequestsCap]++
}

// isStored reports whether the store holds request r.
func (q *seq) isStored(r *seqReq) bool {
	_, _, err := q.f.s.st.Request(r.rid)
	return err == nil
}

// storedBy is the number of id's requests the store holds.
func (q *seq) storedBy(id *identity.Identity) int {
	n := 0
	for _, r := range q.reqs {
		if _, _, err := q.f.s.st.Request(r.rid); err == nil && r.by == id {
			n++
		}
	}
	return n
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

// hasStale reports whether id was served a record of an epoch or version
// that is no longer the current one.
func (q *seq) hasStale(id *identity.Identity) bool {
	v := q.cur()
	e, _ := q.f.s.st.ShareEpoch(seqItem, v)
	return slices.ContainsFunc(q.recs[kid(id)], func(r seqRec) bool { return r.v != v || r.def.Epoch != e })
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
	mode := q.rng.IntN(7) // 0–3 honest, 4 stale record, 5 a complete grant, 6 anything
	if mode < 4 && !slices.ContainsFunc(q.reqs, q.isStored) {
		q.opRequest() // something to approve
	}
	if len(q.reqs) == 0 {
		return
	}
	honest, stale := mode < 4, mode == 4
	r := q.reqs[q.rng.IntN(len(q.reqs))]
	approver := q.any(q.people)
	if mode < 5 {
		var stored []*seqReq
		for _, r := range q.reqs {
			if q.isStored(r) {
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
		if stale { // prefer an admin who holds a stale record
			var olds []*identity.Identity
			for _, id := range cands {
				if q.hasStale(id) {
					olds = append(olds, id)
				}
			}
			if len(olds) > 0 {
				approver = q.any(olds)
			}
		}
	}
	if mode == 5 && !q.completeTarget(&r, &approver) {
		return
	}
	v := q.cur()
	gid := items.GrantIDFor(testTeam, r.rid, seqItem, kid(r.by), v)
	now := q.f.clk.Now()
	nb, uses := now.Add(-time.Minute).Unix(), []uint32{0, 0, 1, 2}[q.rng.IntN(4)] // mostly unlimited: it outlives fetches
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
	if perr != nil && ok && (rec.v != v || rec.def.Epoch != epoch) && q.isAdmin(approver) && approver != r.by {
		q.counts[cStaleRefused]++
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
	q.counts[cApproval]++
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
func (q *seq) opReshare() { q.reshare(q.rng.IntN(4) != 0) }

// opChurn: while a grant W would be released for is live, the admins
// fetch their records, an admin is added and the whole re-share job that
// starts is run, so that the follow-up fetch (runSeq) asks for W of a
// grant of an older epoch and the admins hold stale records.
func (q *seq) opChurn() {
	live := slices.ContainsFunc(q.order, func(id [16]byte) bool {
		sg, ok := q.storedGrant(id)
		if !ok {
			return false
		}
		r, _ := q.releasable(sg)
		return r
	})
	if !live {
		q.logf("churn: no live grant")
		return
	}
	for _, id := range q.admins() {
		q.record(id, false) // so that they hold a stale record after
	}
	q.opAddAdmin()
	q.reshare(true)
}

// reshare runs one step of the pending re-share job of the current
// version (an admin sends sub-shares or derives its record), or with all
// up to 12 steps, until the job is done.
func (q *seq) reshare(all bool) {
	f := q.f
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
					q.counts[cEpochComplete]++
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

// releasable is the harness's reading of the W rule for grant g now:
// complete, not revoked, of the current version, with uses left, and
// bound (bound). It also asks the product's check (productGrant, the
// server's grantOn) and fails if the two disagree.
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
	ok, why := q.bound(ver, apps)
	perr := q.productGrant(ver, apps)
	if (perr == nil) != ok {
		q.fatalf("grant %x: the product's check says %v, the harness's reading %v (%s)", g.ID[:3], perr, ok, why)
	}
	return ok, why
}

// bound is the harness's own reading of the binding part of the W rule
// for approvals apps of version ver, from their raw fields:
// items.ValidPending only checks each approval (signature, signer an
// admin now, terms, window); the rest is computed here: distinct
// approvers; every approval naming the same epoch e, K and DefHash; e
// complete (at most the version's current epoch) and its def on record;
// that stored def of this item and version, as the harness built it, with
// epoch e and the approvals' K and DefHash; and at least max(policy k as
// the harness applied it, the def's K) approvers.
func (q *seq) bound(ver items.Version, apps []wire.Signed) (bool, string) {
	if _, err := items.ValidPending(q.f.s.cur, ver, apps, q.f.clk.Now()); err != nil {
		return false, "an approval is not valid: " + err.Error()
	}
	raw := make([]items.Approval, len(apps))
	signers := map[[32]byte]bool{}
	for i, s := range apps {
		a, err := items.UnmarshalApproval(s.Body)
		if err != nil {
			q.fatalf("approval: %v", err)
		}
		raw[i] = a
		signers[s.Signer] = true
	}
	if len(signers) != len(apps) {
		return false, "an approver twice"
	}
	e, k, dh := raw[0].Epoch, raw[0].K, raw[0].DefHash
	for _, a := range raw {
		if a.Epoch != e || a.K != k || a.DefHash != dh {
			return false, "the approvals name different epochs or defs"
		}
	}
	cur, err := q.f.s.st.ShareEpoch(seqItem, ver.V)
	if err != nil {
		q.fatalf("share epoch: %v", err)
	}
	if e > cur {
		return false, fmt.Sprintf("epoch %d is not complete (current %d)", e, cur)
	}
	defB, err := q.f.s.st.EpochDef(seqItem, ver.V, e)
	if err != nil {
		return false, fmt.Sprintf("epoch %d of v%d not on record: %v", e, ver.V, err)
	}
	def, err := items.UnmarshalShareDef(defB)
	if err != nil {
		q.fatalf("def: %v", err)
	}
	built := q.vers[ver.V].Def
	if def.TeamID != built.TeamID || def.ItemID != seqItem || def.V != ver.V || def.VersionHash != built.VersionHash || def.Epoch != e {
		q.fatalf("the stored def of v%d epoch %d is not of this version", ver.V, e)
	}
	if k != def.K || dh != def.Hash() {
		return false, fmt.Sprintf("the approvals name K %d, not the stored def's K %d (or another def)", k, def.K)
	}
	if need := int(max(q.k, def.K)); len(signers) < need {
		return false, fmt.Sprintf("%d approvers of %d needed", len(signers), need)
	}
	return true, ""
}

// productGrant is the server's own check of a grant before W (grantOn):
// items.ValidGrant, the stored def of the epoch the grant names, and
// items.CheckGrantDef.
func (q *seq) productGrant(ver items.Version, apps []wire.Signed) error {
	ig, err := items.ValidGrant(q.f.s.cur, ver, apps, q.f.clk.Now())
	if err != nil {
		return err
	}
	defB, err := q.f.s.st.EpochDef(seqItem, ver.V, ig.Epoch)
	if err != nil {
		return err
	}
	def, err := items.UnmarshalShareDef(defB)
	if err != nil {
		return err
	}
	return items.CheckGrantDef(ver, def, ig)
}

// opFetch: a grantee (or now and then someone else) fetches W of a grant
// the harness knows. The release must match the harness's reading of the
// rule; a released W must open the version with the grant's shares.
func (q *seq) opFetch() { q.fetch(q.rng.IntN(2) == 0, false) }

// fetch is opFetch; with old it prefers a grant of an older epoch, and
// with live always a live complete grant if there is one.
func (q *seq) fetch(old, live bool) {
	if len(q.grants) == 0 {
		return
	}
	ids := q.order
	g := q.grants[ids[q.rng.IntN(len(ids))]]
	if live || q.rng.IntN(3) != 0 {
		// Mostly a complete grant that is live (current version, not
		// revoked), with old one of an older epoch (a re-share since it
		// completed) if there is one; else any complete grant.
		e, _ := q.f.s.st.ShareEpoch(seqItem, q.cur())
		found := false
		for _, try := range []bool{old, false} {
			for _, id := range q.shuffledIDs(ids) {
				sg, ok := q.storedGrant(id)
				if found || !q.grants[id].complete || !ok || sg.V != q.cur() || sg.Revoked || (try && sg.Epoch >= e) {
					continue
				}
				g, found = q.grants[id], true
			}
		}
		for _, id := range q.shuffledIDs(ids) {
			if !found && q.grants[id].complete {
				g, found = q.grants[id], true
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
	q.counts[cRelease]++
	apps, _ := signedApprovals(sg)
	ver := q.vers[g.v].Version
	ig, err := items.ValidGrant(q.f.s.cur, ver, apps, q.f.clk.Now())
	if err != nil {
		q.fatalf("released W for a grant ValidGrant refuses: %v", err)
	}
	if e, _ := q.f.s.st.ShareEpoch(seqItem, g.v); ig.Epoch < e {
		q.counts[cReleaseOld]++ // a complete grant survived a re-share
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
	q.checkNoKeyOnDisk()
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
			q.counts[cGrantComplete]++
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

// fileStamp is a file's size and modification time.
type fileStamp struct {
	size int64
	mod  time.Time
}

// checkNoKeyOnDisk: no a_v of any version is in a file of the server.
// a_v of a version is combined once (keyOf), when the version first shows
// up here. Each check walks the server's files and reads those whose size
// or modification time changed since it last read them (all of them again
// when a new a_v joins), so that a check after every step stays cheap.
func (q *seq) checkNoKeyOnDisk() {
	for v := uint64(1); v <= q.cur(); v++ {
		if q.keys[v] == nil {
			q.keys[v] = q.keyOf(v)
			clear(q.scanned)
		}
	}
	files := 0
	err := filepath.WalkDir(q.f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "store.lock" {
			return err
		}
		files++
		fi, err := d.Info()
		if err != nil {
			return err
		}
		stamp := fileStamp{fi.Size(), fi.ModTime()}
		if q.scanned[p] == stamp {
			return nil
		}
		q.scanned[p] = stamp
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for v, a := range q.keys {
			if bytes.Contains(b, a) {
				q.fatalf("%s holds a_v of v%d", p, v)
			}
		}
		return nil
	})
	if err != nil || files == 0 {
		q.fatalf("walk: %v (%d files)", err, files)
	}
}

// keyOf combines a_v of version v (the current one: its holders still
// serve their records) from the current epoch's holders' shares, and
// checks that it opens v.
func (q *seq) keyOf(v uint64) []byte {
	if v != q.cur() {
		q.fatalf("a_v of v%d is needed after v%d is superseded", v, v)
	}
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
	if got, err := items.OpenVersion(q.vers[v].Version, a, q.vers[v].Version.W); err != nil || !bytes.Equal(got, q.content[v]) {
		q.fatalf("the combined key does not open v%d: %v", v, err)
	}
	return a
}
