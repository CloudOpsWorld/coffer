package client

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// reportTeam is a team with carol in ops, alice's "db" item in ops, a
// grant of it to carol that carol used (a release) and an audit event of
// carol's naming the item, covered by a published head; every client
// synced.
func reportTeam(t *testing.T) (*team, [16]byte) {
	t.Helper()
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("hunter2"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id, time.Hour, 0)
	if _, err := tm.cl["carol"].Use(ctx(t), id); err != nil {
		t.Fatal(err)
	}
	if err := tm.cl["carol"].PostAudit(ctx(t), AuditEvent{Kind: "team-use", ItemID: id, V: 1, Time: tm.f.Clock.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	tm.cover()
	tm.syncAll()
	return tm, id
}

// TestReportRoundTrip (Task 11): alice's report of ops/db verifies at
// bob's vault and lists the version, request, approval, grant, release
// and event records, each proven, with names; the signer, filter and
// head are bound. A plain member (carol) is refused before any request.
func TestReportRoundTrip(t *testing.T) {
	tm, id := reportTeam(t)
	f := chain.Filter{By: chain.ByItem, Item: id}
	rep, err := tm.cl["alice"].Report(ctx(t), f)
	if err != nil {
		t.Fatal(err)
	}
	v, err := tm.cl["bob"].VerifyReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []chain.Kind
	for _, r := range v.Records {
		kinds = append(kinds, r.Kind)
		if r.Item != id {
			t.Fatalf("record %d of another item", r.Index)
		}
	}
	for _, k := range []chain.Kind{chain.KindVersion, chain.KindRequest, chain.KindApproval, chain.KindGrant, chain.KindRelease, chain.KindEvent} {
		if !slices.Contains(kinds, k) {
			t.Fatalf("no %s record in %v", k, kinds)
		}
	}
	if v.Signer != tm.kid("alice") || v.SignerName != "alice" || v.Filter != f || v.ChainSize == 0 {
		t.Fatalf("report %+v", v)
	}
	for _, r := range v.Records {
		switch r.Kind {
		case chain.KindRelease, chain.KindEvent:
			if r.ActorName != "carol" {
				t.Fatalf("%s by %q", r.Kind, r.ActorName)
			}
		case chain.KindGrant:
			if r.ActorName != "server" || r.SubjectName != "carol" {
				t.Fatalf("grant by %q for %q", r.ActorName, r.SubjectName)
			}
		}
	}
	// alice's own vault verifies it too.
	if _, err := tm.cl["alice"].VerifyReport(rep); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["carol"].Report(ctx(t), f); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("a plain member's report: %v", err)
	}
}

// signedReport is rep's body, edited, signed again by signer.
func signedReport(t *testing.T, rep []byte, signer ed25519.PrivateKey, edit func(b *proto.ReportBody)) []byte {
	t.Helper()
	sg, err := wire.UnmarshalSigned(rep)
	if err != nil {
		t.Fatal(err)
	}
	b, err := proto.UnmarshalReportBody(sg.Body)
	if err != nil {
		t.Fatal(err)
	}
	edit(&b)
	return wire.Sign(signer, proto.DomainReport, b.Marshal()).Marshal()
}

// TestReportTampered (Task 11): a report fails VerifyReport when one
// byte of a record is flipped, a record is removed, a proof is cut
// short, the exporter's signature is replaced, or its head carries one
// witness signature fewer than the quorum: whether or not its maker
// signs the changed report again. A report signed by a plain member, or
// one whose head is ahead of the verifier's log, fails too.
func TestReportTampered(t *testing.T) {
	tm, id := reportTeam(t)
	rep, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id})
	if err != nil {
		t.Fatal(err)
	}
	bob := tm.cl["bob"]
	if _, err := bob.VerifyReport(rep); err != nil {
		t.Fatal(err)
	}
	alice := tm.ids["alice"].Sign
	flip := func(b *proto.ReportBody) { b.Records[1].Leaf[len(b.Records[1].Leaf)-1] ^= 1 }
	remove := func(b *proto.ReportBody) { b.Records = slices.Delete(b.Records, 1, 2) }
	cut := func(b *proto.ReportBody) { b.Records[1].Proof = b.Records[1].Proof[:len(b.Records[1].Proof)-1] }
	fewer := func(b *proto.ReportBody) {
		ch, err := proto.UnmarshalCoSigned(b.Head)
		if err != nil {
			t.Fatal(err)
		}
		ch.Witnesses = ch.Witnesses[:len(ch.Witnesses)-1] // the quorum is 1
		b.Head = proto.MarshalCoSigned(ch)
	}
	sg, _ := wire.UnmarshalSigned(rep)
	unsigned := func(edit func(b *proto.ReportBody)) []byte {
		body, _ := proto.UnmarshalReportBody(sg.Body)
		edit(&body)
		s := sg
		s.Body = body.Marshal()
		return s.Marshal()
	}
	replaced := wire.Sign(tm.ids["bob"].Sign, proto.DomainReport, sg.Body).Marshal() // bob's signature, alice's body
	_, stranger, _ := ed25519.GenerateKey(nil)
	for name, b := range map[string][]byte{
		"flipped, signed again":        signedReport(t, rep, alice, flip),
		"flipped":                      unsigned(flip),
		"removed":                      unsigned(remove),
		"proof cut, signed again":      signedReport(t, rep, alice, cut),
		"proof cut":                    unsigned(cut),
		"signature replaced":           replaced,
		"signed by a stranger":         wire.Sign(stranger, proto.DomainReport, sg.Body).Marshal(),
		"one witness fewer, again":     signedReport(t, rep, alice, fewer),
		"one witness fewer":            unsigned(fewer),
		"another filter, signed again": signedReport(t, rep, alice, func(b *proto.ReportBody) { b.Filter.Item[0] ^= 1 }),
		"by carol":                     signedReport(t, rep, tm.ids["carol"].Sign, func(b *proto.ReportBody) { b.Requester = tm.kid("carol") }),
	} {
		if _, err := bob.VerifyReport(b); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// The log moves on: the report, at an older head, still verifies.
	tm.scope("eng")
	if _, err := bob.VerifyReport(rep); err != nil {
		t.Fatalf("an older report at a newer log: %v", err)
	}
}

// TestReportStaleVerifier: a vault whose verified log is behind a
// report's head cannot judge it (ErrReportStale), and can once synced.
func TestReportStaleVerifier(t *testing.T) {
	tm, id := reportTeam(t)
	behind := tm.extra("bob", Anchor{})
	if _, err := behind.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	tm.scope("eng")
	rep, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := behind.VerifyReport(rep); !errors.Is(err, ErrReportStale) {
		t.Fatalf("behind: %v", err)
	}
	if _, err := behind.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := behind.VerifyReport(rep); err != nil {
		t.Fatalf("synced: %v", err)
	}
	// The maker's own log behind the server's head: sync first.
	stale := tm.extra("alice", Anchor{})
	if _, err := stale.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	tm.scope("web")
	if _, err := stale.Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id}); !errors.Is(err, ErrReportStale) {
		t.Fatalf("maker behind: %v", err)
	}
}

// moveConn publishes a new head (once per trigger) right after it reads
// a ChainRecords page that is not a first page, and counts first pages.
type moveConn struct {
	Conn
	mu     *sync.Mutex
	after  *uint64
	firsts *int
	moves  *int
	move   func()
}

func (c *moveConn) WriteFrame(typ uint16, b []byte) error {
	if typ == proto.TypeChainRecords {
		q, err := proto.UnmarshalChainRecordsReq(b)
		if err != nil {
			return err
		}
		c.mu.Lock()
		*c.after = q.After
		if q.After == 0 {
			*c.firsts++
		}
		c.mu.Unlock()
	}
	return c.Conn.WriteFrame(typ, b)
}

func (c *moveConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	c.mu.Lock()
	move := err == nil && typ == proto.Resp(proto.TypeChainRecords) && *c.after == 0 && *c.moves > 0
	if move {
		*c.moves--
	}
	c.mu.Unlock()
	if move {
		c.move() // the next page names a newer head
	}
	return typ, b, err
}

// TestReportHeadMoves (Task 11): the server publishes a new head between
// a report's pages: the report starts again, at the new head, and
// succeeds; a head that moves at every attempt fails the report.
func TestReportHeadMoves(t *testing.T) {
	var mu sync.Mutex
	var after uint64
	firsts, moves := 0, 0
	tm := newTeam(t)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &moveConn{Conn: c, mu: &mu, after: &after, firsts: &firsts, moves: &moves, move: tm.cover}, nil
	}
	alice := tm.extra("alice", Anchor{})
	if _, err := alice.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	for i := range proto.MaxChainPage + 20 { // two pages of alice's events
		if err := alice.PostAudit(ctx(t), AuditEvent{Kind: "note", Time: int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	tm.cover()
	f := chain.Filter{By: chain.ByMember, Member: tm.kid("alice")}
	mu.Lock()
	moves = 1
	mu.Unlock()
	rep, err := alice.Report(ctx(t), f)
	if err != nil {
		t.Fatal(err)
	}
	if firsts != 2 {
		t.Fatalf("%d starts, want 2", firsts)
	}
	v, err := alice.VerifyReport(rep)
	if err != nil || len(v.Records) < proto.MaxChainPage+20 {
		t.Fatalf("%d records, %v", len(v.Records), err)
	}
	mu.Lock()
	moves, firsts = maxReportRestarts+1, 0
	mu.Unlock()
	if _, err := alice.Report(ctx(t), f); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "kept moving") {
		t.Fatalf("a head moving at every attempt: %v", err)
	}
	if firsts != maxReportRestarts+1 {
		t.Fatalf("%d starts, want %d", firsts, maxReportRestarts+1)
	}
}

// TestReportTooLarge (Task 11): a report of more than maxReportRecords
// records is refused with the "narrow it" error.
func TestReportTooLarge(t *testing.T) {
	tm, id := reportTeam(t)
	defer func(n int) { maxReportRecords = n }(maxReportRecords)
	maxReportRecords = 4
	_, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id})
	if !errors.Is(err, ErrReportTooLarge) || err.Error() != "team: too many records: narrow it with --since" {
		t.Fatalf("too many: %v", err)
	}
	// Since past every record: an empty report, which verifies.
	rep, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id, Since: tm.f.Clock.Now().Unix() + 1})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := tm.cl["bob"].VerifyReport(rep); err != nil || len(v.Records) != 0 {
		t.Fatalf("empty report: %+v %v", v, err)
	}
}
