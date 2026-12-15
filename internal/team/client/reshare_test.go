package client

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// reshareAll runs the named members' Reshare in turn (each after a sync)
// until a round does nothing.
func (tm *team) reshareAll(names ...string) {
	tm.t.Helper()
	for range 4 {
		did := 0
		for _, n := range names {
			tm.sync(n)
			r, err := tm.cl[n].Reshare(ctx(tm.t))
			if err != nil {
				tm.t.Fatalf("%s reshare: %v", n, err)
			}
			did += len(r.Sent) + len(r.Derived)
		}
		if did == 0 {
			return
		}
	}
	tm.t.Fatal("re-share does not settle")
}

func (tm *team) reshare(name string) ReshareResult {
	tm.t.Helper()
	tm.sync(name)
	r, err := tm.cl[name].Reshare(ctx(tm.t))
	if err != nil {
		tm.t.Fatalf("%s reshare: %v", name, err)
	}
	return r
}

func sortedIDs(ids ...[32]byte) [][32]byte {
	slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// TestReshareRunner: adding erin as an admin of ops (k = 2) starts epoch
// 1. alice's and bob's Reshare send (they are the frozen senders), and
// everyone's Reshare derives. The member's complete epoch-0 grant still
// opens afterwards, and a new approval at epoch 1 by erin plus bob opens
// too. Nothing here combines shares outside items.GrantKey: that is the
// static scan items.TestCombineOnlyInGrantKey (PF-6), which covers this
// package's reshare.go.
func TestReshareRunner(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "s3cret")
	rid := tm.ask("carol", id, time.Hour)
	tm.approve("alice", tm.prepare("alice", rid), 1)
	old := tm.approve("bob", tm.prepare("bob", rid), 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no epoch-0 grant")
	}
	if r := tm.reshare("alice"); len(r.Sent)+len(r.Derived) != 0 {
		t.Fatalf("a job with nothing to re-share: %+v", r)
	}
	tm.makeAdmin("erin", "ops")
	if r := tm.reshare("carol"); len(r.Sent)+len(r.Derived) != 0 {
		t.Fatalf("a member has jobs: %+v", r)
	}
	ra := tm.reshare("alice")
	if len(ra.Sent) != 1 || len(ra.Derived) != 0 {
		t.Fatalf("alice: %+v", ra)
	}
	if s := ra.Sent[0]; s.ItemID != id || s.V != 1 || s.Epoch != 1 || !slices.Equal(s.Senders, [][32]byte{tm.kid("alice")}) || len(s.SubShareHashes) != 4 {
		t.Fatalf("alice sent: %+v", s)
	}
	frozen := sortedIDs(tm.kid("alice"), tm.kid("bob"))
	rb := tm.reshare("bob")
	if len(rb.Sent) != 1 || len(rb.Derived) != 1 {
		t.Fatalf("bob: %+v", rb)
	}
	if d := rb.Derived[0]; d.Epoch != 1 || !slices.Equal(d.Senders, frozen) || len(d.SubShareHashes) != 2 {
		t.Fatalf("bob derived: %+v", d)
	}
	for _, n := range []string{"dave", "erin", "alice"} {
		r := tm.reshare(n)
		if len(r.Sent) != 0 || len(r.Derived) != 1 || !slices.Equal(r.Derived[0].Senders, frozen) {
			t.Fatalf("%s: %+v", n, r)
		}
	}
	for _, n := range []string{"alice", "bob", "dave", "erin"} {
		if r := tm.reshare(n); len(r.Sent)+len(r.Derived) != 0 {
			t.Fatalf("%s has jobs after completion: %+v", n, r)
		}
	}
	// The complete epoch-0 grant still opens (one use: W fetched, the
	// server checks it against epoch 0's kept def).
	tm.use("carol", id, "s3cret")
	tm.cl["carol"].Cache().Remove(old.GrantID)
	// A new grant at epoch 1, by the new admin and bob.
	rid2 := tm.ask("carol", id, time.Hour)
	pe := tm.prepare("erin", rid2)
	if pe.Share.Epoch != 1 || pe.Pending != nil {
		t.Fatalf("erin: epoch %d, pending %+v", pe.Share.Epoch, pe.Pending)
	}
	tm.approve("erin", pe, 1)
	pb := tm.prepare("bob", rid2)
	if pb.Pending == nil || pb.Pending.Approvals[0].Approver != tm.kid("erin") {
		t.Fatalf("bob's view: %+v", pb.Pending)
	}
	if app := tm.approve("bob", pb, 1); app.Epoch != 1 {
		t.Fatalf("bob's approval at epoch %d", app.Epoch)
	}
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no epoch-1 grant")
	}
	tm.use("carol", id, "s3cret")
}

// TestReshareRefusesForeignHolder: a server (here a rewritten answer)
// lists a job whose new def holds carol, a member who is not an admin.
// alice's Reshare refuses it on CheckJob, audits it and posts nothing; the
// same job with the honest def would post.
func TestReshareRefusesForeignHolder(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "x")
	var ms proto.MyShare
	err := tm.cl["alice"].do(ctx(t), func(s *session) error {
		ver, signed, err := s.getVersion(id, 0)
		if err != nil {
			return err
		}
		ms, err = s.getShare(ver, signed)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	from, err := items.UnmarshalShareDef(ms.Def)
	if err != nil {
		t.Fatal(err)
	}
	def := func(keys ...[32]byte) []byte {
		to := items.ShareDef{TeamID: from.TeamID, ItemID: from.ItemID, V: from.V, VersionHash: from.VersionHash, Epoch: 1, K: 2}
		for i, k := range sortedIDs(keys...) {
			to.Holders = append(to.Holders, items.Holder{Key: k, X: uint8(i + 1)})
		}
		b := to.Marshal()
		if _, err := items.UnmarshalShareDef(b); err != nil {
			t.Fatalf("the test's def does not decode: %v", err)
		}
		return b
	}
	admins := tm.cl["alice"].State().ScopeAdmins("ops")
	foreign := def(append(slices.Clone(admins), tm.kid("carol"))...)
	honest := def(admins...)
	tp := tm.tap("alice")
	jobs := func(to []byte, send bool) {
		tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
			if req != proto.TypeReshareJobs {
				return typ, body
			}
			j := proto.Job{From: ms.Def, To: to, MustSend: send, MustDerive: !send}
			if !send {
				j.Senders = sortedIDs(tm.kid("alice"), tm.kid("bob"))
			}
			return proto.Resp(proto.TypeReshareJobs), proto.JobList{Jobs: []proto.Job{j}}.Marshal()
		})
	}
	for _, send := range []bool{true, false} {
		jobs(foreign, send)
		r, err := tm.cl["alice"].Reshare(ctx(t))
		if err != nil || len(r.Sent)+len(r.Derived) != 0 {
			t.Fatalf("foreign holder (send %v): %+v %v", send, r, err)
		}
		if n := tp.count(proto.TypePostSubShares) + tp.count(proto.TypeGetSubShares) + tp.count(proto.TypePostShare); n != 0 {
			t.Fatalf("foreign holder (send %v): %d re-share requests sent", send, n)
		}
	}
	if !tm.audited("team-reshare", "refused") {
		t.Fatal("the refused job is not audited")
	}
	// Control: the honest def gets as far as posting (the server, which
	// has no such job, refuses it).
	jobs(honest, true)
	if _, err := tm.cl["alice"].Reshare(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if tp.count(proto.TypePostSubShares) != 1 {
		t.Fatal("the honest job was not posted: the refusal above proves nothing")
	}
}

// TestUseCorruptNamesSenders (P2-17): alice, a frozen sender of epoch 1,
// sends sub-shares from a different split to each holder (each verifies
// and is signed by alice). The derived epoch is corrupt: the member's
// epoch-1 grant fails with ErrSharesCorrupt, naming the epoch, every
// frozen sender (alice and bob) and every approver of the grant (erin and
// bob: an approver who seals a bad share to the grantee causes the same
// failure, P2-20) as possible sources, without blaming any one of them
// (signatures do not show which bytes were wrong), and no one else
// (final review, T8 m-1).
func TestUseCorruptNamesSenders(t *testing.T) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "x")
	tm.makeAdmin("erin", "ops")
	bad := tm.kid("alice")
	newSubShares = func(ver items.Version, from items.ShareDef, rec items.ShareRecord, to items.ShareDef, me *identity.Identity,
		recipients map[[32]byte]identity.Public) ([]wire.Signed, error) {
		if wire.KeyID(me.Public().Sign) != bad {
			return items.NewSubShares(ver, from, rec, to, me, recipients)
		}
		out := make([]wire.Signed, len(to.Holders))
		for i := range to.Holders {
			subs, err := items.NewSubShares(ver, from, rec, to, me, recipients)
			if err != nil {
				return nil, err
			}
			out[i] = subs[i]
		}
		return out, nil
	}
	t.Cleanup(func() { newSubShares = items.NewSubShares })
	tm.reshareAll("alice", "bob", "dave", "erin")
	rid := tm.ask("carol", id, time.Hour)
	tm.approve("erin", tm.prepare("erin", rid), 1)
	tm.approve("bob", tm.prepare("bob", rid), 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no grant")
	}
	_, err := tm.cl["carol"].Use(ctx(t), id)
	if !errors.Is(err, ErrSharesCorrupt) || !errors.Is(err, items.ErrSharesCorrupt) {
		t.Fatalf("use of a corrupt epoch: %v", err)
	}
	msg := err.Error()
	for _, w := range []string{"epoch 1", `sub-shares of "alice" and "bob"`, `approvers "bob" and "erin"`} {
		if !strings.Contains(msg, w) {
			t.Fatalf("%q does not name %s", msg, w)
		}
	}
	for _, w := range []string{"dave", "sent bad data"} {
		if strings.Contains(msg, w) {
			t.Fatalf("%q says %s", msg, w)
		}
	}
}
