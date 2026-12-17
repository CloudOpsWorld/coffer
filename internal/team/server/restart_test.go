package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
)

// mailOf returns the bodies of kind in id's mailbox.
func (f *fx) mailOf(id *identity.Identity, kind uint8) [][]byte {
	f.t.Helper()
	var out [][]byte
	for _, m := range f.sync(id, 0, 0).Mail {
		if m.Kind == kind {
			out = append(out, m.Body)
		}
	}
	return out
}

// TestRemovalRotationSurvivesRestart (I1): a removal's pending rotation is
// on disk, so a restart inside the batch window still rotates at its end;
// the removed member stays refused after the restart (M2).
func TestRemovalRotationSurvivesRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	k1 := bytes.Clone(f.s.KnockKeys()[0]) // Close wipes the published keys
	f.removeMember(f.m2, "ops")
	f.reopen()
	if f.s.PeerCheck(f.m2.Public().Sign) == nil {
		t.Fatal("removed member admitted after a restart")
	}
	f.s.tick(f.clk.Add(time.Minute))
	if ks := f.s.KnockKeys(); !bytes.Equal(ks[0], k1) {
		t.Fatal("rotated before the batch window ended")
	}
	f.s.tick(f.clk.Add(RemovalBatch))
	if ks := f.s.KnockKeys(); bytes.Equal(ks[0], k1) {
		t.Fatal("the removal's rotation was lost on restart")
	}
	if _, ok := f.s.st.RotateDue(); ok {
		t.Fatal("rotate-due kept after the rotation")
	}
	f.reopen()
	k2 := bytes.Clone(f.s.KnockKeys()[0])
	f.s.tick(f.clk.Add(time.Minute))
	if !bytes.Equal(f.s.KnockKeys()[0], k2) {
		t.Fatal("rotated again after a restart with nothing due")
	}
}

// TestRemovalRotationSafetyNet (I1): with the due record lost (a crash
// between the log append and its write), load sees a removal after the
// current key was made and rotates at the first tick.
func TestRemovalRotationSafetyNet(t *testing.T) {
	f := newFx(t)
	f.team()
	k1 := bytes.Clone(f.s.KnockKeys()[0]) // Close wipes the published keys
	f.removeMember(f.m2, "ops")
	f.s.Close()
	if err := os.Remove(filepath.Join(f.dir, "rotate-due")); err != nil {
		t.Fatal(err)
	}
	f.open()
	f.s.tick(f.clk.Add(time.Second))
	if bytes.Equal(f.s.KnockKeys()[0], k1) {
		t.Fatal("no rotation for a removal after the current key")
	}
}

// TestGenesisRotationSurvivesRestart (I1): if the team key cannot be made
// at genesis, the founders are not left on the bootstrap key past a
// restart, with or without the due record.
func TestGenesisRotationSurvivesRestart(t *testing.T) {
	for _, lose := range []bool{false, true} {
		f := newFx(t)
		rotateFail = func() bool { return true }
		f.boot()
		rotateFail = nil
		if ks := f.s.KnockKeys(); len(ks) != 1 || !bytes.Equal(ks[0], f.bootK) {
			t.Fatalf("lose=%v: rotation did not fail", lose)
		}
		f.s.Close()
		if lose {
			if err := os.Remove(filepath.Join(f.dir, "rotate-due")); err != nil {
				t.Fatal(err)
			}
		}
		f.open()
		f.s.tick(f.clk.Add(time.Second))
		ks := f.s.KnockKeys()
		if bytes.Equal(ks[0], f.bootK) {
			t.Fatalf("lose=%v: still on the bootstrap key after a restart", lose)
		}
		if got := f.knockKeysIn(f.f1); len(got) != 1 || !bytes.Equal(got[0], ks[0]) {
			t.Fatalf("lose=%v: founder did not get the team key", lose)
		}
	}
}

// TestKnockMailRetrySurvivesRestart (I1): knock key mail that could not be
// delivered is queued on disk and delivered after a restart.
func TestKnockMailRetrySurvivesRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	f.removeMember(f.m2, "ops")
	m1 := kid(f.m1)
	deliverFail = func(id [32]byte) bool { return id == m1 }
	f.s.tick(f.clk.Add(RemovalBatch))
	deliverFail = nil
	k2 := bytes.Clone(f.s.KnockKeys()[0])
	for _, k := range f.knockKeysIn(f.m1) {
		if bytes.Equal(k, k2) {
			t.Fatal("delivery did not fail")
		}
	}
	f.reopen()
	f.s.tick(f.clk.Add(time.Second))
	got := f.knockKeysIn(f.m1)
	if len(got) == 0 || !bytes.Equal(got[len(got)-1], k2) {
		t.Fatal("queued knock mail lost on restart")
	}
	if out, _ := f.s.st.Outbox(); len(out) != 0 {
		t.Fatalf("outbox not emptied: %d", len(out))
	}
}

// TestRevokeNoticeQueued (M5): a revoke whose notice cannot be delivered
// succeeds, and the notice is delivered later, across a restart.
func TestRevokeNoticeQueued(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{4}, "ops", items.TierStandard)
	_, g := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	m1 := kid(f.m1)
	deliverFail = func(id [32]byte) bool { return id == m1 }
	f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	deliverFail = nil
	if n := len(f.mailOf(f.m1, proto.MailRevoked)); n != 0 {
		t.Fatal("delivery did not fail")
	}
	f.reopen()
	f.s.tick(f.clk.Add(time.Second))
	rs := f.mailOf(f.m1, proto.MailRevoked)
	if len(rs) != 1 || !bytes.Equal(rs[0], g[:]) {
		t.Fatalf("revoke notices after retry: %d", len(rs))
	}
}

// TestApprovalRetryIdempotent (M5): an approval whose grant notice cannot
// be delivered is stored and its notice queued; posting the same bytes
// again succeeds (even with the grantee's mailbox full); the notice
// arrives once.
func TestApprovalRetryIdempotent(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{4}, "ops", items.TierStandard)
	sa, g := f.mkApproval(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	body := proto.Reasoned{Signed: sa.Marshal()}.Marshal()
	m1 := kid(f.m1)
	deliverFail = func(id [32]byte) bool { return id == m1 }
	f.ok(f.sess(f.f2), proto.TypePostApproval, body)
	deliverFail = nil
	f.s.maxMailbox = f.s.st.MailCount(m1) // full
	f.ok(f.sess(f.f2), proto.TypePostApproval, body)
	f.s.maxMailbox = MaxMailbox
	f.s.tick(f.clk.Add(time.Second))
	f.ok(f.sess(f.f2), proto.TypePostApproval, body)
	as := f.mailOf(f.m1, proto.MailGrant)
	if len(as) != 1 || !bytes.Equal(as[0], g[:]) {
		t.Fatalf("grant notices: %d", len(as))
	}
	if _, err := f.s.st.Grant(g); err != nil {
		t.Fatal(err)
	}
}

// TestKnockKeysWiped (M7): a pruned knock key and, on Close, the kept ones
// are wiped in memory.
func TestKnockKeysWiped(t *testing.T) {
	f := newFx(t)
	f.team()
	boot := f.s.knock[0].Key
	if !bytes.Equal(boot, f.bootK) {
		t.Fatal("first key is not the bootstrap key")
	}
	f.s.tick(f.clk.Add(25 * time.Hour))
	if len(f.s.knock) != 1 || !bytes.Equal(boot, make([]byte, len(boot))) {
		t.Fatal("pruned bootstrap key not wiped")
	}
	cur, pub := f.s.knock[0].Key, f.s.KnockKeys()[0]
	f.s.Close()
	if !bytes.Equal(cur, make([]byte, 32)) || !bytes.Equal(pub, make([]byte, 32)) {
		t.Fatal("knock keys not wiped on Close")
	}
}

// TestProofsOutsideTheLock (M3): proofs are computed without the server
// mutex, on a snapshot of the leaves that later appends do not touch.
func TestProofsOutsideTheLock(t *testing.T) {
	f := newFx(t)
	f.team()
	size := f.st.Seq
	root := merkle.Root(f.s.leaves[:size])
	leaf := f.s.leaves[2]
	calls, free := 0, 0
	proofHook = func() {
		calls++
		if f.s.mu.TryLock() {
			free++
			f.s.mu.Unlock()
			if calls == 1 {
				f.addMember(f.m3, "m3", "eng") // appends while proving
			}
		}
	}
	defer func() { proofHook = nil }()
	resp := f.ok(f.sess(f.m1), proto.TypeGetProofs, proto.GetProofs{Size: size, Indices: []uint64{2}}.Marshal())
	if calls != 1 || free != 1 {
		t.Fatalf("%d proof runs, %d with the mutex free", calls, free)
	}
	pr, err := proto.UnmarshalProofs(resp)
	if err != nil || len(pr.Inclusion) != 1 {
		t.Fatal(err)
	}
	if err := merkle.VerifyInclusion(2, size, leaf, pr.Inclusion[0], root); err != nil {
		t.Fatal(err)
	}
	if f.st.Seq != size+1 {
		t.Fatal("the append did not happen")
	}
}

// TestRequestsCappedPerSender (M4): one member cannot fill an admin's
// mailbox with requests; others still get through; an ack frees room.
func TestRequestsCappedPerSender(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x26}
	f.putItem(item, "ops", items.TierStandard)
	f.s.maxHeldRequests = 2
	post := func(id *identity.Identity, n byte) (*proto.Error, bool) {
		req, err := items.NewRequest(id, items.Request{RequestID: [16]byte{n}, ItemID: item, Want: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		_, perr, keep := call(t, f.s, f.sess(id), proto.TypePostRequest, proto.Reasoned{Signed: req.Marshal()}.Marshal())
		return perr, keep
	}
	for i := byte(1); i <= 2; i++ {
		if perr, _ := post(f.m1, i); perr != nil {
			t.Fatal(perr)
		}
	}
	if perr, _ := post(f.m1, 3); perr == nil || perr.Code != proto.CodeFull {
		t.Fatalf("third held request: %v", perr)
	}
	if perr, _ := post(f.m2, 4); perr != nil {
		t.Fatalf("another member's request: %v", perr)
	}
	for _, adm := range []*identity.Identity{f.f1, f.f2} {
		f.ok(f.sess(adm), proto.TypeMailAck, proto.MailAck{UpTo: f.s.st.MailNext(kid(adm))}.Marshal())
	}
	if perr, _ := post(f.m1, 5); perr != nil {
		t.Fatalf("after the admins' ack: %v", perr)
	}
}

// TestAuditCappedByBytes (M4): the audit quota is in bytes.
func TestAuditCappedByBytes(t *testing.T) {
	f := newFx(t)
	f.team()
	ev := wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("grant used")).Marshal()
	f.s.maxAuditBytes = uint64(2*len(ev) + len(ev)/2)
	for i := 0; i < 2; i++ {
		f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: ev}.Marshal())
	}
	f.refused(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: ev}.Marshal(), proto.CodeFull)
}

// TestWitnessRemovalRotatesKnock: a key that leaves the witness set held
// the knock key, so its removal rotates it like a member removal (within
// RemovalBatch, surviving a restart, with the load safety net). The
// outgoing witness may still fetch the current key until the handover
// head is published (R30), and the new witness gets it.
func TestWitnessRemovalRotatesKnock(t *testing.T) {
	for _, lose := range []bool{false, true} {
		f := newFx(t)
		f.team()
		if !f.cosign(f.wit) {
			t.Fatal("first head")
		}
		k1 := bytes.Clone(f.s.KnockKeys()[0])
		w2 := newEd(t)
		f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
		f.s.Close()
		if lose { // the due record lost: the safety net in load
			if err := os.Remove(filepath.Join(f.dir, "rotate-due")); err != nil {
				t.Fatal(err)
			}
		}
		f.open()
		if !lose {
			f.s.tick(f.clk.Add(time.Minute))
			if !bytes.Equal(f.s.KnockKeys()[0], k1) {
				t.Fatal("rotated before the batch window ended")
			}
			f.clk.Add(RemovalBatch)
		}
		f.s.tick(f.clk.Add(time.Second))
		k2 := f.s.KnockKeys()[0]
		if bytes.Equal(k2, k1) {
			t.Fatalf("no rotation after a witness removal (due record lost: %v)", lose)
		}
		for _, k := range []edKey{w2, f.wit} { // new, and outgoing until the handover (R30)
			got, err := proto.UnmarshalWitnessKnock(f.ok(newSession(k.pub), proto.TypeKnockKey, nil))
			if err != nil || !bytes.Equal(got.Key, k2) {
				t.Fatalf("witness did not get the new key: %v", err)
			}
		}
	}
}

// TestOutgoingWitnessNeverStuck (R30): an outgoing witness keeps reaching
// the server across the removal's knock rotation and past KnockGrace, so
// the handover head can always be co-signed; once it is published, the
// outgoing witness is refused at TLS and cannot fetch the key.
func TestOutgoingWitnessNeverStuck(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	k1 := bytes.Clone(f.s.KnockKeys()[0])
	w2 := newEd(t)
	f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
	f.s.tick(f.clk.Add(RemovalBatch + time.Minute))
	f.s.tick(f.clk.Add(KnockGrace + time.Hour))
	if ks := f.s.KnockKeys(); len(ks) != 1 || bytes.Equal(ks[0], k1) {
		t.Fatal("the removal's rotation did not happen, or the old key did not lapse")
	}
	if f.cosign(w2) {
		t.Fatal("handover head published with the new set only")
	}
	// The outgoing witness fetches the current key and co-signs over the
	// network with it.
	ss := newSession(f.wit.pub)
	got, err := proto.UnmarshalWitnessKnock(f.ok(ss, proto.TypeKnockKey, nil))
	if err != nil || !bytes.Equal(got.Key, f.s.KnockKeys()[0]) {
		t.Fatalf("outgoing witness did not get the current key: %v", err)
	}
	n := f.serve()
	c, err := f.dial(n, f.wit.priv, got.Key)
	if err != nil {
		t.Fatalf("outgoing witness cannot reach the server: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wt := f.wits[wire.KeyID(f.wit.pub)]
	if err := wt.Step(ctx, c); !errors.Is(err, witness.ErrRetired) {
		t.Fatalf("outgoing witness: %v", err)
	}
	c.Close()
	if r := f.sync(f.m1, 0, 0); r.Head == nil || r.Head.Head.Size != f.st.Seq {
		t.Fatal("handover head not published")
	}
	// Published: refused at TLS, and no key any more.
	if f.s.PeerCheck(f.wit.pub) == nil {
		t.Fatal("outgoing witness admitted after the handover")
	}
	if c, err := f.dial(n, f.wit.priv, got.Key); err == nil {
		c.Close()
		t.Fatal("outgoing witness connected after the handover")
	}
	f.closed(newSession(f.wit.pub), proto.TypeKnockKey, nil)
}

// TestHandoverRotatesKnock: under R30 an outgoing witness may have fetched
// the current knock key until the handover head; publishing that head
// schedules another rotation (persisted, within RemovalBatch), so the
// removed witness does not keep the port key, and it cannot fetch the new
// one.
func TestHandoverRotatesKnock(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	w2 := newEd(t)
	f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
	f.s.tick(f.clk.Add(RemovalBatch + time.Minute)) // the removal's rotation
	got, err := proto.UnmarshalWitnessKnock(f.ok(newSession(f.wit.pub), proto.TypeKnockKey, nil))
	if err != nil || !bytes.Equal(got.Key, f.s.KnockKeys()[0]) {
		t.Fatalf("outgoing witness: %v", err)
	}
	f.cosign(w2)
	if !f.cosign(f.wit) {
		t.Fatal("handover head not published")
	}
	if _, ok := f.s.st.RotateDue(); !ok {
		t.Fatal("no rotation scheduled at the handover")
	}
	f.reopen()
	f.s.tick(f.clk.Add(time.Minute))
	if !bytes.Equal(f.s.KnockKeys()[0], got.Key) {
		t.Fatal("rotated before the batch window ended")
	}
	f.s.tick(f.clk.Add(RemovalBatch))
	if bytes.Equal(f.s.KnockKeys()[0], got.Key) {
		t.Fatal("the key the outgoing witness fetched is still current after the handover")
	}
	f.closed(newSession(f.wit.pub), proto.TypeKnockKey, nil)
}

// TestOutgoingWitnessReadsCapped (R31): while a handover is pending, the
// server keeps its candidate at the handover size (the first head
// spanning the witness change), and an outgoing witness reads nothing
// past it: GetLog, GetProofs and GetHead stop there. It still co-signs
// that candidate; after the handover the next head covers the rest.
func TestOutgoingWitnessReadsCapped(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	w2 := newEd(t)
	f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
	hand := f.st.Seq
	f.scope("later") // appended after the witness change
	f.s.tick(f.clk.Add(5 * time.Minute))

	out := newSession(f.wit.pub)
	hs, err := proto.UnmarshalHeads(f.ok(out, proto.TypeGetHead, nil))
	if err != nil || hs.Candidate == nil || hs.Candidate.Head.Size != hand {
		t.Fatalf("candidate during the handover: %v %+v", err, hs.Candidate)
	}
	le, err := proto.UnmarshalLogEntries(f.ok(out, proto.TypeGetLog, proto.GetLog{From: 0, To: f.st.Seq}.Marshal()))
	if err != nil || uint64(len(le.Entries)) != hand {
		t.Fatalf("outgoing GetLog returned %d entries, cap %d (%v)", len(le.Entries), hand, err)
	}
	f.refused(out, proto.TypeGetLog, proto.GetLog{From: hand, To: f.st.Seq}.Marshal(), proto.CodeNotFound)
	// Any To past the cap gets the same answer, so the real log size
	// can't be probed.
	for _, to := range []uint64{hand + 1, f.st.Seq, f.st.Seq + 1, 1 << 40} {
		le, err := proto.UnmarshalLogEntries(f.ok(out, proto.TypeGetLog, proto.GetLog{From: 0, To: to}.Marshal()))
		if err != nil || uint64(len(le.Entries)) != hand {
			t.Fatalf("outgoing GetLog to %d: %v", to, err)
		}
	}
	f.refused(out, proto.TypeGetProofs, proto.GetProofs{Size: f.st.Seq, OldSize: 1}.Marshal(), proto.CodeNotFound)
	// The new witness reads everything.
	if le, err := proto.UnmarshalLogEntries(f.ok(newSession(w2.pub), proto.TypeGetLog, proto.GetLog{From: hand, To: f.st.Seq}.Marshal())); err != nil || len(le.Entries) != 1 {
		t.Fatalf("new witness GetLog: %v", err)
	}

	// Both co-sign the handover candidate; it is published at its size.
	f.cosign(w2)
	if !f.cosign(f.wit) {
		t.Fatal("handover head not published")
	}
	r := f.sync(f.m1, 0, 0)
	if r.Head == nil || r.Head.Head.Size != hand || len(r.Handovers) != 1 {
		t.Fatalf("published %+v, %d handovers", r.Head, len(r.Handovers))
	}
	// The next head covers the entries after the change (new set only).
	f.s.tick(f.clk.Add(time.Minute))
	if !f.cosign(w2) {
		t.Fatal("post-handover head not published")
	}
	if r := f.sync(f.m1, 0, 0); r.Head.Head.Size != f.st.Seq {
		t.Fatal("post-handover head does not cover the later entries")
	}
}

// handoverAfterRemovalRotation builds a pending handover that drops f.wit,
// lets the removal's own rotation fire, and returns the new witness.
func handoverAfterRemovalRotation(t *testing.T, f *fx) edKey {
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	w2 := newEd(t)
	f.apply(mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: []ed25519.PublicKey{w2.pub}, Quorum: 1}.Marshal(), f.f1, f.f2))
	f.s.tick(f.clk.Add(RemovalBatch + time.Minute))
	if _, ok := f.s.st.RotateDue(); ok {
		t.Fatal("fixture: the removal's rotation is still due")
	}
	f.cosign(w2)
	return w2
}

// TestHandoverRotationNotPersisted: if the rotation due at a handover can't
// be recorded, the handover head is not published; once it can, it is.
func TestHandoverRotationNotPersisted(t *testing.T) {
	f := newFx(t)
	f.team()
	handoverAfterRemovalRotation(t, f)
	rotateDueHook = func() error { return errors.New("disk full") }
	defer func() { rotateDueHook = nil }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f.wits[wire.KeyID(f.wit.pub)].Step(ctx, &handleConn{s: f.s, ss: newSession(f.wit.pub)})
	if h, _ := f.s.st.HandoverHeads(); len(h) != 0 {
		t.Fatal("handover head stored without its rotation on disk")
	}
	if hs, _ := proto.UnmarshalHeads(f.ok(f.sess(f.f1), proto.TypeGetHead, nil)); hs.Published.Head.Size == f.st.Seq {
		t.Fatal("handover head published without its rotation on disk")
	}
	rotateDueHook = nil
	f.s.tick(f.clk.Add(time.Second)) // retries the publication
	if h, _ := f.s.st.HandoverHeads(); len(h) != 1 {
		t.Fatal("tick did not publish the handover head once the record can be written")
	}
	if _, ok := f.s.st.RotateDue(); !ok {
		t.Fatal("no rotation recorded")
	}
}

// TestHandoverRotationSafetyNet: a published handover head that dropped a
// witness and is newer than the knock key, with no rotation recorded,
// rotates the key after load, once the head can no longer have been
// published under the current key (at most DefaultMaxHeadAge after its
// time); once rotated, a restart rotates no more.
func TestHandoverRotationSafetyNet(t *testing.T) {
	f := newFx(t)
	f.team()
	handoverAfterRemovalRotation(t, f)
	if !f.cosign(f.wit) {
		t.Fatal("handover head not published")
	}
	if err := f.s.st.ClearRotateDue(); err != nil {
		t.Fatal(err)
	}
	old := bytes.Clone(f.s.KnockKeys()[0])
	f.reopen()
	f.s.tick(f.clk.Add(teamlog.DefaultMaxHeadAge + time.Second))
	got := bytes.Clone(f.s.KnockKeys()[0]) // Close wipes the served keys
	if bytes.Equal(got, old) {
		t.Fatal("load did not rotate the key the outgoing witness could fetch")
	}
	f.reopen()
	f.s.tick(f.clk.Add(time.Second))
	if !bytes.Equal(f.s.KnockKeys()[0], got) {
		t.Fatal("rotated again after the handover was covered")
	}
}

// TestInviteKnockSurvivesRestart (N13): an open invite's knock key is on
// the listener again after a restart (it is kept sealed under the storage
// key).
func TestInviteKnockSurvivesRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	body := f.inviteReq(f.f1, [32]byte{0x42}, f.clk.Now().Add(time.Hour).Unix(), "")
	inv, _ := proto.UnmarshalInvite(body)
	k := bytes.Clone(inv.Knock)
	f.ok(f.sess(f.f1), proto.TypeInvite, body)
	f.reopen()
	found := false
	for _, x := range f.s.KnockKeys() {
		found = found || bytes.Equal(x, k)
	}
	if !found {
		t.Fatal("the invite's knock key was lost on restart")
	}
}

// TestOutboxRetryPastBadFile (final review I-3): one unreadable queued
// notice does not stop the retries: a queued revocation notice next to it
// is still delivered, and the bad file is logged.
func TestOutboxRetryPastBadFile(t *testing.T) {
	f := newFx(t)
	var mu sync.Mutex
	var logs []string
	f.logf = func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, fmt.Sprintf(format, a...))
	}
	f.reopen()
	f.team()
	ver := f.putItem([16]byte{4}, "ops", items.TierStandard)
	_, g := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	m1 := kid(f.m1)
	deliverFail = func(id [32]byte) bool { return id == m1 }
	f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	deliverFail = nil
	// A second queued notice (for m2), whose file then goes missing (the
	// store's layout: outbox/<member>/<kind>-<tag>).
	m2, tag := kid(f.m2), [16]byte{9}
	if err := f.s.st.QueueOut(m2, proto.MailKnockKey, tag, []byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.dir, "outbox", hex.EncodeToString(m2[:]), fmt.Sprintf("%02x-%s", proto.MailKnockKey, hex.EncodeToString(tag[:])))); err != nil {
		t.Fatal(err)
	}
	if n := len(f.mailOf(f.m1, proto.MailRevoked)); n != 0 {
		t.Fatal("delivery did not fail")
	}
	f.s.tick(f.clk.Add(time.Second))
	rs := f.mailOf(f.m1, proto.MailRevoked)
	if len(rs) != 1 || !bytes.Equal(rs[0], g[:]) {
		t.Fatalf("revoke notices after the retry: %d (an unreadable outbox file blocked it)", len(rs))
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, l := range logs {
		found = found || strings.Contains(l, "outbox")
	}
	if !found {
		t.Fatalf("the unreadable outbox file was not logged: %q", logs)
	}
}

// TestWitnessChainAcrossRestart (Review Focus 1): the witness co-signs at
// chain size 4; the server is closed and opened again from its directory,
// reloads its chain, and the next candidates (size 4, then 6) are
// co-signed with no alarm.
func TestWitnessChainAcrossRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	check := func(leaves [][32]byte) {
		t.Helper()
		leaves = f.leavesWith(leaves)
		if !f.cosign(f.wit) {
			t.Fatalf("head at chain size %d not published", len(leaves))
		}
		want := chain.Ref{Shard: f.logChain(), Size: uint64(len(leaves)), Root: merkle.Root(leaves)}
		if c := f.published().Head.Chains; len(c) != 1 || c[0] != want {
			t.Fatalf("published chains %+v, want %+v", c, want)
		}
		if f.wits[wire.KeyID(f.wit.pub)].Alarmed() {
			t.Fatal("witness alarmed")
		}
	}
	leaves := f.appendChain(4)
	f.s.tick(f.clk.Add(RepublishAfter))
	check(leaves)
	f.reopen()
	f.s.tick(f.clk.Add(RepublishAfter))
	check(leaves)
	leaves = f.appendChain(2)
	f.s.tick(f.clk.Add(RepublishAfter))
	check(leaves)
}

// TestLogKeyChangeKeepsChain (P6-2): a node set replaces the log node's
// key and the server restarts with the new key. The chain's id comes from
// the team id, not the node key, so it does not disappear: the witness
// co-signs the next heads, a client's checks (CheckHead from the state at
// the last head it accepted, CheckChainGrowth) accept them, and the chain
// grows from the same records.
func TestLogKeyChangeKeepsChain(t *testing.T) {
	f := newFx(t)
	f.team()
	leaves := f.appendChain(2)
	f.s.tick(f.clk.Add(RepublishAfter))
	if !f.cosign(f.wit) {
		t.Fatal("head at chain size 2")
	}
	prev, prevSt := f.published(), f.st

	newNode := newEd(t)
	f.apply(mkEntry(teamlog.KindNodeSet, teamlog.NodeSet{Header: f.header(),
		Nodes: []teamlog.Node{{Key: newNode.pub, Role: teamlog.RoleLog, Addr: "127.0.0.1:7001"}}}.Marshal(), f.f1, f.f2))
	f.node = newNode
	f.reopen()
	leaves = f.appendChain(1)
	f.s.tick(f.clk.Add(RepublishAfter))
	leaves = f.leavesWith(leaves)
	if !f.cosign(f.wit) {
		t.Fatal("head after the log key change not published")
	}
	if f.wits[wire.KeyID(f.wit.pub)].Alarmed() {
		t.Fatal("witness alarmed")
	}
	p := f.published()
	want := chain.Ref{Shard: f.logChain(), Size: uint64(len(leaves)), Root: merkle.Root(leaves)}
	if c := p.Head.Chains; len(c) != 1 || c[0] != want {
		t.Fatalf("published chains %+v, want %+v", c, want)
	}
	if p.Server.Signer != wire.KeyID(newNode.pub) {
		t.Fatal("head not signed by the new log key")
	}
	if err := teamlog.CheckHead(prevSt, f.st, *p, f.clk.Now()); err != nil {
		t.Fatalf("client check: %v", err)
	}
	if err := teamlog.CheckChainGrowth(prev.Head, p.Head); err != nil {
		t.Fatalf("chain growth: %v", err)
	}
}
