package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/teamlog"
)

// chainTap wraps a client's connections: it can refuse to dial (offline),
// rewrite Sync responses (heads) and rewrite ChainProofs answers.
type chainTap struct {
	offline atomic.Bool
	// proofsFail answers every ChainProofs request with CodeInternal.
	proofsFail atomic.Bool
	items      atomic.Pointer[func(r *proto.ItemList)]
	sync       atomic.Pointer[func(r *proto.SyncResp)]
	proofs     atomic.Pointer[func(r *proto.ChainProofs)]
	// proofHook, when set, runs as each ChainProofs answer arrives.
	proofHook atomic.Pointer[func()]
}

func (ct *chainTap) dial(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
	if ct.offline.Load() {
		return nil, errors.New("test: the server is unreachable")
	}
	c, err := Dial(ctx, addr, s, node, knock)
	if err != nil {
		return nil, err
	}
	return &tapped{Conn: c, ct: ct}, nil
}

func (ct *chainTap) onSync(f func(r *proto.SyncResp))      { ct.sync.Store(&f) }
func (ct *chainTap) onProofs(f func(r *proto.ChainProofs)) { ct.proofs.Store(&f) }

type tapped struct {
	Conn
	ct *chainTap
}

func (t *tapped) ReadFrame() (uint16, []byte, error) {
	typ, b, err := t.Conn.ReadFrame()
	if err != nil {
		return typ, b, err
	}
	switch typ {
	case proto.Resp(proto.TypeSync):
		if f := t.ct.sync.Load(); f != nil && *f != nil {
			if r, derr := proto.UnmarshalSyncResp(b); derr == nil {
				(*f)(&r)
				b = r.Marshal()
			}
		}
	case proto.Resp(proto.TypeListItems):
		if f := t.ct.items.Load(); f != nil && *f != nil {
			if r, derr := proto.UnmarshalItemList(b); derr == nil {
				(*f)(&r)
				b = r.Marshal()
			}
		}
	case proto.Resp(proto.TypeChainProofs):
		if f := t.ct.proofHook.Load(); f != nil && *f != nil {
			(*f)()
		}
		if t.ct.proofsFail.Load() {
			return proto.TypeError, (&proto.Error{Code: proto.CodeInternal, Msg: "internal"}).Marshal(), nil
		}
		if f := t.ct.proofs.Load(); f != nil && *f != nil {
			if r, derr := proto.UnmarshalChainProofs(b); derr == nil {
				(*f)(&r)
				b = r.Marshal()
			}
		}
	}
	return typ, b, err
}

// receiptTeam founds a team with scope ops and member carol, whose client
// (and every later one) dials through the returned tap.
func receiptTeam(t *testing.T) (*team, *chainTap) {
	t.Helper()
	tm := newTeam(t)
	ct := &chainTap{}
	tm.dial = ct.dial
	tm.scope("ops")
	tm.admit("carol", "ops")
	return tm, ct
}

// cover has the server publish a head over its chain as it is now: it
// makes a new head when the log grows or its head is RepublishAfter old.
func (tm *team) cover() { tm.f.Advance(server.RepublishAfter) }

// logRef is the log chain's reference in h (zero if it carries none).
func logRef(h teamlog.TreeHead, team [16]byte) chain.Ref {
	for _, r := range h.Chains {
		if r.Shard == chain.LogChainID(team) {
			return r
		}
	}
	return chain.Ref{}
}

// postEvent has name post one signed audit event; it returns the receipt
// it adds.
func (tm *team) postEvent(name, detail string) Receipt {
	tm.t.Helper()
	c := tm.cl[name]
	before := c.Receipts()
	if err := c.PostAudit(ctx(tm.t), AuditEvent{Kind: "use", Time: tm.f.Clock.Now().Unix(), Detail: detail}); err != nil {
		tm.t.Fatalf("post audit: %v", err)
	}
	after := c.Receipts()
	if len(after) != len(before)+1 || after[len(after)-1].Kind != chain.KindEvent {
		tm.t.Fatalf("receipts %+v after a post", after)
	}
	return after[len(after)-1]
}

// TestReceiptConfirmed: a posted event and a fetched version are
// confirmed at the first sync whose head covers them, and leave the list.
func TestReceiptConfirmed(t *testing.T) {
	tm, _ := receiptTeam(t)
	item := tm.put(items.TierStandard, "s3cret")
	carol := tm.cl["carol"]
	ev := tm.postEvent("carol", "first")
	ver, err := carol.Version(ctx(t), item)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.Version(ctx(t), item); err != nil { // once per (item, version)
		t.Fatal(err)
	}
	rs := carol.Receipts()
	if len(rs) != 2 || rs[1].Kind != chain.KindVersion || rs[1].Item != item || rs[1].V != ver.V || rs[1].Scope != "ops" || rs[0].Scope != "" {
		t.Fatalf("receipts %+v", rs)
	}
	if ev.Made != tm.f.Clock.Now().Unix() {
		t.Fatalf("made %d", ev.Made)
	}
	tm.cover()
	r := tm.sync("carol")
	if r.Confirmed != 2 || len(r.Missing) != 0 {
		t.Fatalf("confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
	if rs := carol.Receipts(); len(rs) != 0 {
		t.Fatalf("receipts left %+v", rs)
	}
}

// staleChain makes every head carol accepts carry the log chain at ref
// (re-signed by the server and the witnesses), so the records written
// after ref are never covered.
func (tm *team) staleChain(ct *chainTap, ref chain.Ref) {
	ct.onSync(func(r *proto.SyncResp) {
		if r.Head == nil {
			return
		}
		h := r.Head.Head
		h.Chains = slices.Clone(h.Chains)
		for i := range h.Chains {
			if h.Chains[i].Shard == ref.Shard {
				h.Chains[i] = ref
			}
		}
		ch := tm.f.SignHead(h)
		r.Head = &ch
	})
}

// TestReceiptPendingNotMissing (Review Focus 4): a receipt the accepted
// head does not cover yet is pending, with no report, 14 minutes on; at
// 16 minutes it is missing, once.
func TestReceiptPendingNotMissing(t *testing.T) {
	tm, ct := receiptTeam(t)
	h, _ := tm.cl["carol"].Head()
	tm.staleChain(ct, logRef(h.Head, tm.teamID))
	ev := tm.postEvent("carol", "late")
	tm.f.Advance(14 * time.Minute)
	r := tm.sync("carol")
	if r.Confirmed != 0 || len(r.Missing) != 0 || len(tm.cl["carol"].Receipts()) != 1 {
		t.Fatalf("at 14 minutes: confirmed %d, missing %+v, receipts %+v", r.Confirmed, r.Missing, tm.cl["carol"].Receipts())
	}
	tm.f.Advance(2 * time.Minute)
	r = tm.sync("carol")
	if len(r.Missing) != 1 || r.Missing[0] != ev {
		t.Fatalf("at 16 minutes: missing %+v", r.Missing)
	}
	if rs := tm.cl["carol"].Receipts(); len(rs) != 0 {
		t.Fatalf("a missing receipt stayed: %+v", rs)
	}
	tm.f.Advance(time.Minute)
	if r := tm.sync("carol"); len(r.Missing) != 0 {
		t.Fatalf("reported again: %+v", r.Missing)
	}
}

// TestReceiptOfflineNotMissing: an hour with the server unreachable, so
// no head is accepted, makes nothing missing; the first sync after it
// confirms the receipt.
func TestReceiptOfflineNotMissing(t *testing.T) {
	tm, ct := receiptTeam(t)
	tm.postEvent("carol", "offline")
	ct.offline.Store(true)
	for range 6 {
		tm.f.Advance(10 * time.Minute)
		r, err := tm.cl["carol"].Sync(ctx(t))
		if err == nil {
			t.Fatal("synced while offline")
		}
		if r.Confirmed != 0 || len(r.Missing) != 0 {
			t.Fatalf("offline: confirmed %d, missing %+v", r.Confirmed, r.Missing)
		}
	}
	if n := len(tm.cl["carol"].Receipts()); n != 1 {
		t.Fatalf("%d receipts after the outage", n)
	}
	ct.offline.Store(false)
	tm.cover()
	r := tm.sync("carol")
	if r.Confirmed != 1 || len(r.Missing) != 0 {
		t.Fatalf("after the outage: confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
}

// TestReceiptForgedRecord: a server that answers the covered index with
// another member's record, or with the right leaf and a wrong proof, or
// leaves the index out, gets the receipt reported missing.
func TestReceiptForgedRecord(t *testing.T) {
	tm, ct := receiptTeam(t)
	bob := tm.kid("bob")
	for _, c := range []struct {
		name string
		edit func(r *proto.ChainProofs)
	}{
		{"a changed leaf (another actor)", func(r *proto.ChainProofs) {
			for i := range r.Records {
				rec, err := chain.Unmarshal(r.Records[i].Leaf)
				if err != nil {
					t.Fatal(err)
				}
				rec.Actor = bob
				r.Records[i].Leaf = rec.Marshal()
			}
		}},
		{"wrong proof", func(r *proto.ChainProofs) {
			for i := range r.Records {
				if len(r.Records[i].Proof) == 0 {
					r.Records[i].Proof = [][32]byte{{1}}
				} else {
					r.Records[i].Proof[0][0] ^= 1
				}
			}
		}},
		{"left out", func(r *proto.ChainProofs) { r.Records = nil }},
	} {
		ev := tm.postEvent("carol", c.name)
		tm.cover()
		ct.onProofs(c.edit)
		r := tm.sync("carol")
		ct.onProofs(nil)
		if r.Confirmed != 0 || len(r.Missing) != 1 || r.Missing[0] != ev {
			t.Fatalf("%s: confirmed %d, missing %+v", c.name, r.Confirmed, r.Missing)
		}
		if n := len(tm.cl["carol"].Receipts()); n != 0 {
			t.Fatalf("%s: %d receipts left", c.name, n)
		}
	}
}

// TestReceiptOtherRecordAtIndex: an index that holds another member's
// genuine record (a valid leaf, its valid proof) does not confirm this
// member's receipt for it: the receipt is reported missing.
func TestReceiptOtherRecordAtIndex(t *testing.T) {
	tm, _ := receiptTeam(t)
	item := tm.put(items.TierStandard, "s3cret")
	carol := tm.cl["carol"]
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	rv := carol.Receipts()[0] // alice's version record, which carol may read
	ev := tm.postEvent("carol", "mine")
	forged := Receipt{Index: rv.Index, Kind: chain.KindEvent, Digest: ev.Digest, Made: ev.Made}
	carol.SetReceipts([]Receipt{forged})
	tm.cover()
	r := tm.sync("carol")
	if r.Confirmed != 0 || len(r.Missing) != 1 || r.Missing[0] != forged {
		t.Fatalf("confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
}

// TestReceiptsScopeLeft (F27): carol leaves scope ops holding a version
// receipt of an ops item; the sync that applies the removal drops it (the
// server no longer shows her the record), and nothing is missing.
func TestReceiptsScopeLeft(t *testing.T) {
	tm, _ := receiptTeam(t)
	tm.scope("dev")
	pub := tm.pubs["carol"]
	tm.govern("alice", "bob", teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: "carol", Scope: "dev"}.Marshal()
	})
	item := tm.put(items.TierStandard, "s3cret")
	carol := tm.cl["carol"]
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	if n := len(carol.Receipts()); n != 1 {
		t.Fatalf("%d receipts", n)
	}
	key := tm.kid("carol")
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: key, Scope: "ops"}.Marshal()
	})
	// govern's last syncs applied the removal (carol's among them).
	if rs := carol.Receipts(); len(rs) != 0 {
		t.Fatalf("receipts kept %+v", rs)
	}
	tm.f.Advance(20 * time.Minute)
	if r := tm.sync("carol"); len(r.Missing) != 0 {
		t.Fatalf("missing %+v", r.Missing)
	}
	if !tm.changed("carol", "removed from scope ops") {
		t.Fatalf("carol's changes %q", tm.changes["carol"])
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if len(tm.missing["carol"]) != 0 {
		t.Fatalf("missing %+v", tm.missing["carol"])
	}
}

// TestReceiptScopeRemovalNotCoSigned (fix round 1, concern 3): carol's
// removal from scope ops, applied by the server but not yet co-signed,
// does not make the server hide the record of the version she fetched:
// it judges her read rights at the co-signed head she checks against, so
// her sync confirms the receipt instead of reporting it missing.
func TestReceiptScopeRemovalNotCoSigned(t *testing.T) {
	tm, _ := receiptTeam(t)
	tm.scope("dev") // carol stays a member, in dev
	pub := tm.pubs["carol"]
	tm.govern("alice", "bob", teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: "carol", Scope: "dev"}.Marshal()
	})
	item := tm.put(items.TierStandard, "s3cret")
	carol := tm.cl["carol"]
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	tm.cover()
	tm.f.CoSign() // a co-signed head covers the record; carol is in ops there
	key := tm.kid("carol")
	tm.sync("alice")
	pc, err := tm.cl["alice"].Propose(ctx(t), teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: key, Scope: "ops"}.Marshal()
	})
	if err != nil {
		t.Fatal(err)
	}
	tm.sync("bob")
	ps, err := tm.cl["bob"].Pending(ctx(t))
	if err != nil || len(ps) != 1 || ps[0].ID != pc.ID {
		t.Fatalf("pending: %v %v", ps, err)
	}
	if _, err := tm.cl["bob"].CoSign(ctx(t), ps[0]); err != nil {
		t.Fatal(err)
	}
	// Applied, not co-signed (no f.CoSign; no time passes, so no
	// witness round): a record the server leaves out is missing at once.
	r := tm.sync("carol")
	if len(r.Missing) != 0 || r.Confirmed != 1 {
		t.Fatalf("confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
}

// TestReceiptAuthorKeptAfterScopeLeft (fix round 1): the server shows an
// author its version's record whatever its scopes, so carol's receipt of
// a version she wrote is not dropped when she leaves the scope: it is
// confirmed.
func TestReceiptAuthorKeptAfterScopeLeft(t *testing.T) {
	tm, ct := receiptTeam(t)
	tm.scope("dev")
	pub := tm.pubs["carol"]
	tm.govern("alice", "bob", teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: "carol", Scope: "dev"}.Marshal()
	})
	key := tm.kid("carol")
	admin := func(kind teamlog.Kind) {
		tm.govern("alice", "bob", kind, func(h teamlog.Header) []byte {
			return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: key}.Marshal()
		})
	}
	admin(teamlog.KindScopeAdminAdd) // to write in ops
	carol := tm.cl["carol"]
	// No head covers the record until carol has left ops.
	tm.staleChain(ct, logRef(tm.headOf("carol"), tm.teamID))
	item, _, err := carol.PutVersion(ctx(t), "ops", "hers", items.TierStandard, content("s3cret"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	if rs := carol.Receipts(); len(rs) != 1 || rs[0].Scope != "" {
		t.Fatalf("receipts %+v", rs)
	}
	admin(teamlog.KindScopeAdminRemove)
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: key, Scope: "ops"}.Marshal()
	})
	if _, _, ok := carol.Member(key); !ok || len(carol.Receipts()) != 1 {
		t.Fatalf("after leaving ops: member %v, receipts %+v", ok, carol.Receipts())
	}
	ct.sync.Store(nil)
	tm.cover()
	r := tm.sync("carol")
	tm.mu.Lock()
	missing := len(tm.missing["carol"])
	tm.mu.Unlock()
	if r.Confirmed != 1 || missing != 0 {
		t.Fatalf("confirmed %d, missing %d (receipts %+v)", r.Confirmed, missing, carol.Receipts())
	}
}

// changed reports whether name's last syncs listed line among Changes
// (tracked by trackChanges).
func (tm *team) changed(name, line string) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return slices.Contains(tm.changes[name], line)
}

// TestReceiptChanges: the sync that applies an entry adding this member
// to a group lists one line for it, and a later client of the same
// identity starting from the anchor does not list it again.
func TestReceiptChanges(t *testing.T) {
	tm, _ := groupTeam(t)
	tm.groupChange(true, []string{"m1"}, nil)
	if !tm.changed("m1", "added to group ops/oncall") {
		t.Fatalf("m1's changes %q", tm.changes["m1"])
	}
	if tm.changed("m2", "added to group ops/oncall") {
		t.Fatal("m2 was told of m1's change")
	}
	h, _ := tm.cl["m1"].Head()
	c := tm.extra("m1", Anchor{Size: h.Head.Size, Root: h.Head.Root})
	r, err := c.Sync(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Changes) != 0 {
		t.Fatalf("replayed changes %q", r.Changes)
	}
}

// TestReceiptMissingKeptUntilForgotten (fix round 1, I3): a receipt a
// sync reports missing stays listed, and is reported again, until the
// agent forgets it (once audited); a membership change likewise stays
// pending until forgotten.
func TestReceiptMissingKeptUntilForgotten(t *testing.T) {
	tm, ct := receiptTeam(t)
	h, _ := tm.cl["carol"].Head()
	tm.staleChain(ct, logRef(h.Head, tm.teamID))
	ev := tm.postEvent("carol", "late")
	tm.f.Advance(16 * time.Minute)
	carol := tm.cl["carol"]
	for i := range 2 {
		r, err := carol.Sync(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Missing) != 1 || r.Missing[0] != ev || len(carol.Receipts()) != 1 {
			t.Fatalf("sync %d (not forgotten): missing %+v, receipts %+v", i, r.Missing, carol.Receipts())
		}
	}
	carol.ForgetReceipts([]Receipt{ev})
	if rs := carol.Receipts(); len(rs) != 0 {
		t.Fatalf("forgotten receipts listed: %+v", rs)
	}
	if r, _ := carol.Sync(ctx(t)); r == nil || len(r.Missing) != 0 {
		t.Fatalf("reported after it was forgotten: %+v", r)
	}

	gt, _ := groupTeam(t)
	gt.groupChange(false, []string{"m1"}, nil)
	m1 := gt.cl["m1"]
	for i := range 2 {
		r, err := m1.Sync(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(r.Changes, []string{"added to group ops/oncall"}) || !slices.Equal(m1.PendingChanges(), r.Changes) {
			t.Fatalf("sync %d (not forgotten): changes %q, pending %q", i, r.Changes, m1.PendingChanges())
		}
	}
	m1.ForgetChanges(1)
	if r, err := m1.Sync(ctx(t)); err != nil || len(r.Changes) != 0 || len(m1.PendingChanges()) != 0 {
		t.Fatalf("after forgetting: %+v %v", r, err)
	}
}

// TestPendingChangesBounded (fix round 2): while the agent's audit keeps
// failing, at most MaxPendingChanges changes are kept, the oldest; the
// newer are counted until the agent forgets the count.
func TestPendingChangesBounded(t *testing.T) {
	id, err := identity.New([16]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{TeamID: [16]byte{1}, Genesis: [32]byte{1}, Addr: "127.0.0.1:1", Node: make(ed25519.PublicKey, ed25519.PublicKeySize),
		Keys: NewKeys(id, nil, 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Wipe()
	line := func(i int) string { return fmt.Sprintf("added to scope s%d", i) }
	var lines []string
	for i := range MaxPendingChanges - 1 {
		lines = append(lines, line(i))
	}
	c.mu.Lock()
	c.addChangesLocked(lines)
	c.addChangesLocked([]string{line(MaxPendingChanges - 1), line(MaxPendingChanges), line(MaxPendingChanges + 1)})
	c.mu.Unlock()
	got := c.PendingChanges()
	if len(got) != MaxPendingChanges || got[0] != line(0) || got[len(got)-1] != line(MaxPendingChanges-1) || c.DroppedChanges() != 2 {
		t.Fatalf("%d kept (first %q, last %q), %d dropped", len(got), got[0], got[len(got)-1], c.DroppedChanges())
	}
	c.ForgetChanges(1)
	c.mu.Lock()
	c.addChangesLocked([]string{"room for one", "and one more"})
	c.mu.Unlock()
	if got := c.PendingChanges(); got[len(got)-1] != "room for one" || c.DroppedChanges() != 3 {
		t.Fatalf("after forgetting one: last %q, %d dropped", got[len(got)-1], c.DroppedChanges())
	}
	c.ForgetDroppedChanges(3)
	if n := c.DroppedChanges(); n != 0 {
		t.Fatalf("%d dropped after forgetting", n)
	}
}

// TestReceiptsBounded: past MaxReceipts the oldest receipts are dropped,
// the newest MaxReceipts kept, and the drop is reported once.
func TestReceiptsBounded(t *testing.T) {
	var events []Event
	id, err := identity.New([16]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{TeamID: [16]byte{1}, Genesis: [32]byte{1}, Addr: "127.0.0.1:1", Node: make(ed25519.PublicKey, ed25519.PublicKeySize),
		Keys: NewKeys(id, nil, 0), Audit: func(e Event) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Wipe()
	rs := make([]Receipt, MaxReceipts+1)
	for i := range rs {
		rs[i] = Receipt{Index: uint64(i), Kind: chain.KindEvent, Digest: sha256.Sum256([]byte{byte(i), byte(i >> 8)}), Made: 1}
	}
	c.SetReceipts(rs)
	got := c.Receipts()
	if len(got) != MaxReceipts || got[0].Index != 1 || got[len(got)-1].Index != MaxReceipts {
		t.Fatalf("%d receipts kept, from %d", len(got), got[0].Index)
	}
	c.addReceipt(Receipt{Index: MaxReceipts + 1, Kind: chain.KindEvent, Made: 1})
	if got := c.Receipts(); len(got) != MaxReceipts || got[0].Index != 2 {
		t.Fatalf("after one more: %d receipts, from %d", len(got), got[0].Index)
	}
	n := 0
	for _, e := range events {
		if e.Decision == "receipts-dropped" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the drop was reported %d times", n)
	}
}

// TestReceiptsCodec: the receipts round-trip, and the decoder refuses a
// kind other than event and version, too many receipts and trailing
// bytes.
func TestReceiptsCodec(t *testing.T) {
	rs := []Receipt{
		{Index: 7, Kind: chain.KindEvent, Digest: [32]byte{1}, Made: 100},
		{Index: 9, Kind: chain.KindVersion, Digest: [32]byte{2}, Item: [16]byte{3}, V: 4, Made: -1, Scope: "ops", Fails: 2},
		{Index: 10, Kind: chain.KindVersion, Scope: strings.Repeat("s", proto.MaxScope), Fails: 255}, // an item scope's cap
	}
	b := EncodeReceipts(rs)
	got, err := DecodeReceipts(b)
	if err != nil || !slices.Equal(got, rs) {
		t.Fatalf("round trip %+v %v", got, err)
	}
	if got, err := DecodeReceipts(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %+v %v", got, err)
	}
	bad := slices.Clone(rs)
	bad[0].Kind = chain.KindGrant
	if _, err := DecodeReceipts(EncodeReceipts(bad)); err == nil {
		t.Fatal("a grant receipt decoded")
	}
	if _, err := DecodeReceipts(append(slices.Clone(b), 0)); err == nil {
		t.Fatal("trailing bytes decoded")
	}
	many := make([]Receipt, MaxReceipts+1)
	for i := range many {
		many[i] = Receipt{Kind: chain.KindEvent}
	}
	if _, err := DecodeReceipts(EncodeReceipts(many)); err == nil {
		t.Fatal("too many receipts decoded")
	}
}

// TestReceiptBatchFitsBudget (F27): a batch of the largest records the
// chain holds, each with a full-depth proof, fits the server's answer
// budget, so a covered index left out is never the budget's doing.
func TestReceiptBatchFitsBudget(t *testing.T) {
	if receiptBatch < 1 || receiptBatch > proto.MaxProofIndices {
		t.Fatalf("batch %d", receiptBatch)
	}
	r := proto.ChainProofs{Consistency: make([][32]byte, 64)}
	for i := range receiptBatch {
		r.Records = append(r.Records, proto.ChainLeaf{Index: uint64(i), Leaf: bytes.Repeat([]byte{1}, chain.MaxRecord), Proof: make([][32]byte, 64)})
	}
	if n := len(r.Marshal()); n > proto.MaxFrame {
		t.Fatalf("a full batch is %d bytes", n)
	}
}

// TestReceiptProofsAlwaysFail (security review 1): a server that answers
// every ChainProofs request with CodeInternal does not keep receipts
// pending for ever: once past ReceiptGrace, a covered receipt whose check
// failed maxCheckFailures times is reported missing, and so is one no
// head covers.
func TestReceiptProofsAlwaysFail(t *testing.T) {
	tm, ct := receiptTeam(t)
	ev := tm.postEvent("carol", "covered")
	tm.cover()
	tm.sync("carol")
	if n := len(tm.cl["carol"].Receipts()); n != 0 {
		t.Fatalf("setup: %d receipts", n)
	}
	tm.cl["carol"].SetReceipts([]Receipt{ev})
	ct.proofsFail.Store(true)
	late := tm.postEvent("carol", "never covered")
	tm.staleChain(ct, logRef(tm.headOf("carol"), tm.teamID))
	for i := range maxCheckFailures {
		tm.f.Advance(time.Minute)
		if r := tm.sync("carol"); len(r.Missing) != 0 || r.Confirmed != 0 {
			t.Fatalf("sync %d within the grace: confirmed %d, missing %+v", i, r.Confirmed, r.Missing)
		}
	}
	tm.f.Advance(ReceiptGrace)
	r := tm.sync("carol")
	var ids []Receipt
	for _, m := range r.Missing {
		ids = append(ids, m.id())
	}
	if len(ids) != 2 || !slices.Contains(ids, ev) || !slices.Contains(ids, late) {
		t.Fatalf("past the grace: missing %+v (want %+v and %+v)", r.Missing, ev, late)
	}
	if n := len(tm.cl["carol"].Receipts()); n != 0 {
		t.Fatalf("%d receipts left", n)
	}
}

// TestReceiptFailuresPersisted (fix round 1, I1): the failed checks of a
// covered receipt are kept in the receipt, so a new client from the
// persisted receipts (a lock and an unlock) goes on counting: past the
// grace, the next failure reports it missing.
func TestReceiptFailuresPersisted(t *testing.T) {
	tm, ct := receiptTeam(t)
	ev := tm.postEvent("carol", "covered")
	tm.cover()
	ct.proofsFail.Store(true)
	carol := tm.cl["carol"]
	for i := range maxCheckFailures - 1 {
		tm.f.Advance(time.Minute)
		if r := tm.sync("carol"); len(r.Missing) != 0 {
			t.Fatalf("sync %d: missing %+v", i, r.Missing)
		}
	}
	b := EncodeReceipts(carol.Receipts())
	rs, err := DecodeReceipts(b)
	if err != nil || len(rs) != 1 || int(rs[0].Fails) != maxCheckFailures-1 {
		t.Fatalf("persisted %+v, %v", rs, err)
	}
	again := tm.extra("carol", carol.Anchor())
	again.SetReceipts(rs)
	tm.f.Advance(ReceiptGrace)
	r, err := again.Sync(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Missing) != 1 || r.Missing[0].id() != ev.id() {
		t.Fatalf("after the unlock: missing %+v", r.Missing)
	}
}

// TestReceiptCancelNotFailure (fix round 1): a sync whose ctx is cancelled
// while it checks counts no failed check.
func TestReceiptCancelNotFailure(t *testing.T) {
	tm, ct := receiptTeam(t)
	tm.postEvent("carol", "covered")
	tm.cover()
	carol := tm.cl["carol"]
	cctx, cancel := context.WithCancel(ctx(t))
	fn := func() { cancel() }
	ct.proofHook.Store(&fn)
	ct.proofsFail.Store(true) // the answer after the cancel is a failure
	if _, err := carol.Sync(cctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("sync: %v", err)
	}
	if rs := carol.Receipts(); len(rs) != 1 || rs[0].Fails != 0 {
		t.Fatalf("receipts after a cancelled check %+v", rs)
	}
}

// headOf is name's accepted head.
func (tm *team) headOf(name string) teamlog.TreeHead {
	h, _ := tm.cl[name].Head()
	return h.Head
}

// TestReceiptScopeNotFromItemList (security review 2): the server's item
// list relabelling an item into a scope carol is not in does not drop her
// receipt of the version she fetched: its scope comes from the signed
// version, and the receipt is confirmed.
func TestReceiptScopeNotFromItemList(t *testing.T) {
	tm, ct := receiptTeam(t)
	tm.scope("dev")
	item := tm.put(items.TierStandard, "s3cret")
	carol := tm.cl["carol"]
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	ct.items.Store(ptr(func(r *proto.ItemList) {
		for i := range r.Items {
			r.Items[i].Scope = "dev"
		}
	}))
	if l, err := carol.ListItems(ctx(t)); err != nil || len(l) != 1 || l[0].Scope != "dev" {
		t.Fatalf("relabelled list %+v %v", l, err)
	}
	tm.cover()
	r := tm.sync("carol")
	if r.Confirmed != 1 || len(r.Missing) != 0 {
		t.Fatalf("confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
}

func ptr[T any](v T) *T { return &v }

// TestReceiptsUnknownScopeKept (security review 2): a version receipt
// without a verified scope (one persisted without it) is never dropped as
// a scope left.
func TestReceiptsUnknownScopeKept(t *testing.T) {
	tm, _ := receiptTeam(t)
	r := Receipt{Index: 1 << 40, Kind: chain.KindVersion, Item: [16]byte{9}, V: 1, Made: tm.f.Clock.Now().Unix()}
	tm.cl["carol"].SetReceipts([]Receipt{r})
	tm.cl["carol"].dropReceiptsLeft(tm.cl["carol"].State())
	if rs := tm.cl["carol"].Receipts(); len(rs) != 1 {
		t.Fatalf("receipts %+v", rs)
	}
}

// TestReceiptOldVersionConfirms (P6-7 as amended): carol fetches a
// version whose record an earlier co-signed head already covers; her
// fetch record is not co-signed yet, but it is what lets her read the
// version record (the server takes it from its whole chain), so the
// next sync, at the same head, confirms the receipt and reports nothing
// missing.
func TestReceiptOldVersionConfirms(t *testing.T) {
	tm, _ := receiptTeam(t)
	item := tm.put(items.TierStandard, "s3cret")
	tm.cover()
	carol := tm.cl["carol"]
	if _, err := carol.Version(ctx(t), item); err != nil {
		t.Fatal(err)
	}
	rs := carol.Receipts()
	if len(rs) != 1 || rs[0].Kind != chain.KindVersion {
		t.Fatalf("receipts %+v", rs)
	}
	r := tm.sync("carol")
	if r.Confirmed != 1 || len(r.Missing) != 0 {
		t.Fatalf("confirmed %d, missing %+v", r.Confirmed, r.Missing)
	}
}
