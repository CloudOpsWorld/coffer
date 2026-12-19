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
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/teamlog"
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
	flip := func(b *proto.ReportBody) { r := b.Pages[0].Records; r[1].Leaf[len(r[1].Leaf)-1] ^= 1 }
	remove := func(b *proto.ReportBody) { b.Pages[0].Records = slices.Delete(b.Pages[0].Records, 1, 2) }
	cut := func(b *proto.ReportBody) { r := b.Pages[0].Records; r[1].Proof = r[1].Proof[:len(r[1].Proof)-1] }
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
		"removed, signed again":        signedReport(t, rep, alice, remove), // the server's page signature
		"page signature flipped":       signedReport(t, rep, alice, func(b *proto.ReportBody) { b.Pages[0].Sig[0] ^= 1 }),
		"no pages":                     signedReport(t, rep, alice, func(b *proto.ReportBody) { b.Pages = nil }),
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
	maxReportRecords = 1 << 16
	// A bound in bytes below the report's size refuses it before signing
	// (T11-3: the agent's verify bound).
	full, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByItem, Item: id})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["alice"].ReportWithin(ctx(t), chain.Filter{By: chain.ByItem, Item: id}, len(full)-1); !errors.Is(err, ErrReportTooLarge) {
		t.Fatalf("past the byte bound: %v", err)
	}
	if _, err := tm.cl["alice"].ReportWithin(ctx(t), chain.Filter{By: chain.ByItem, Item: id}, len(full)); err != nil {
		t.Fatalf("at the byte bound: %v", err)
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

// signerWorld is a log of 5 states whose signers change: the log node
// key rotates at 3 (n1 to n2), the witness w1 is replaced by w2 at 4,
// and at 5 the witnesses are w2 and w3 with quorum 2; a role history fed
// them, its leaves, and the keys.
type signerWorld struct {
	states  []*teamlog.State
	roles   teamlog.RoleHistory
	leaves  [][32]byte
	n1, n2  ed25519.PrivateKey
	w1, w2  ed25519.PrivateKey
	w3      ed25519.PrivateKey
	teamID  [16]byte
	genesis [32]byte
}

func newSignerWorld(t *testing.T) *signerWorld {
	t.Helper()
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	w := &signerWorld{n1: key(), n2: key(), w1: key(), w2: key(), w3: key(), teamID: [16]byte{7}, genesis: [32]byte{8}}
	node := func(k ed25519.PrivateKey) []teamlog.Node {
		return []teamlog.Node{{Key: pub(k), Role: teamlog.RoleLog, Addr: "log"}}
	}
	admins := map[[32]byte]bool{{1}: true}
	mk := func(seq uint64, n ed25519.PrivateKey, wits []ed25519.PublicKey, q uint8) *teamlog.State {
		return &teamlog.State{TeamID: w.teamID, GenesisHash: w.genesis, Seq: seq, TeamAdmins: admins,
			Scopes: map[string]map[[32]byte]bool{}, Nodes: node(n), Witnesses: wits, Quorum: q}
	}
	w.states = []*teamlog.State{nil,
		mk(1, w.n1, []ed25519.PublicKey{pub(w.w1)}, 1),
		mk(2, w.n1, []ed25519.PublicKey{pub(w.w1)}, 1),
		mk(3, w.n2, []ed25519.PublicKey{pub(w.w1)}, 1),
		mk(4, w.n2, []ed25519.PublicKey{pub(w.w2)}, 1),
		mk(5, w.n2, []ed25519.PublicKey{pub(w.w2), pub(w.w3)}, 2),
	}
	kinds := []teamlog.Kind{0, teamlog.KindGenesis, teamlog.KindMemberAdd, teamlog.KindNodeSet, teamlog.KindWitnessSet, teamlog.KindWitnessSet}
	for n := 1; n < len(w.states); n++ {
		w.roles.Note(w.states[n-1], w.states[n], kinds[n])
		w.leaves = append(w.leaves, [32]byte{byte(n)})
	}
	return w
}

// head is a head of the log at size n with a fabricated chain reference,
// signed by node and by wits.
func (w *signerWorld) head(n uint64, node ed25519.PrivateKey, wits ...ed25519.PrivateKey) teamlog.CoSigned {
	h := teamlog.TreeHead{TeamID: w.teamID, GenesisHash: w.genesis, Size: n, Root: merkle.Root(w.leaves[:n]), Time: 1,
		Chains: []chain.Ref{{Shard: chain.LogChainID(w.teamID), Size: 99, Root: [32]byte{9}}}}
	ch := teamlog.CoSigned{Head: h, Server: wire.Sign(node, teamlog.HeadDomain, h.Marshal())}
	for _, k := range wits {
		ch.Witnesses = append(ch.Witnesses, wire.Sign(k, teamlog.HeadDomain, h.Marshal()))
	}
	return ch
}

// TestReportHeadSignersAtSize (T11-4, Minor 6): a report's head is judged
// by the log's signers at its own size, not today's: an older head signed
// by the log key since rotated, and by a witness since removed, still
// verifies; a head at a size after the witness's removal (with any chain
// reference) does not count its signature, nor a rotated-out log key's;
// a head at a size before a witness was added does not count the newer
// one; a 2-of-2 quorum needs both witnesses.
func TestReportHeadSignersAtSize(t *testing.T) {
	w := newSignerWorld(t)
	st := w.states[len(w.states)-1]
	check := func(ch teamlog.CoSigned) error {
		_, err := checkReportHeadOffline(st, w.leaves, &w.roles, ch)
		return err
	}
	for name, ch := range map[string]teamlog.CoSigned{
		"before the rotation":         w.head(2, w.n1, w.w1),
		"after the rotation":          w.head(3, w.n2, w.w1),
		"after the witness replaced":  w.head(4, w.n2, w.w2),
		"2 of 2":                      w.head(5, w.n2, w.w2, w.w3),
		"2 of 2, a stranger's too":    w.head(5, w.n2, w.w2, w.w3, w.w1),
		"the removed witness ignored": w.head(4, w.n2, w.w1, w.w2),
	} {
		if err := check(ch); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, ch := range map[string]teamlog.CoSigned{
		"the rotated-out log key":             w.head(4, w.n1, w.w2),
		"the new log key before its rotation": w.head(2, w.n2, w.w1),
		"the removed witness, after removal":  w.head(4, w.n2, w.w1),
		"a witness before it was added":       w.head(3, w.n2, w.w2),
		"1 of 2":                              w.head(5, w.n2, w.w2),
		"1 of 2 and a removed one":            w.head(5, w.n2, w.w3, w.w1),
	} {
		if err := check(ch); !errors.Is(err, ErrHead) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := check(w.head(6, w.n2, w.w2, w.w3)); !errors.Is(err, ErrReportStale) {
		t.Errorf("past the verified log: %v", err)
	}
}

// TestReportTamperedQuorum2 (Minor 6): with two witnesses and a quorum of
// 2, a report verifies, and one whose head lost one witness signature
// fails, signed again by its maker or not.
func TestReportTamperedQuorum2(t *testing.T) {
	tm := newTeamQuorum(t, 2, 2)
	rep, err := tm.cl["alice"].Report(ctx(t), chain.Filter{By: chain.ByMember, Member: tm.kid("alice")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.cl["bob"].VerifyReport(rep); err != nil {
		t.Fatal(err)
	}
	fewer := func(b *proto.ReportBody) {
		ch, err := proto.UnmarshalCoSigned(b.Head)
		if err != nil || len(ch.Witnesses) != 2 {
			t.Fatalf("head %d witnesses: %v", len(ch.Witnesses), err)
		}
		ch.Witnesses = ch.Witnesses[1:]
		b.Head = proto.MarshalCoSigned(ch)
	}
	if _, err := tm.cl["bob"].VerifyReport(signedReport(t, rep, tm.ids["alice"].Sign, fewer)); !errors.Is(err, ErrHead) {
		t.Fatalf("one witness of two: %v", err)
	}
}

// pagesReport is a report by alice of her own events, over two pages at
// least, and the team.
func pagesReport(t *testing.T) (*team, []byte) {
	t.Helper()
	tm := newTeam(t)
	alice := tm.cl["alice"]
	for i := range proto.MaxChainPage + 20 {
		if err := alice.PostAudit(ctx(t), AuditEvent{Kind: "note", Time: int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	tm.cover()
	tm.syncAll()
	rep, err := alice.Report(ctx(t), chain.Filter{By: chain.ByMember, Member: tm.kid("alice")})
	if err != nil {
		t.Fatal(err)
	}
	return tm, rep
}

// TestReportPagesSigned (T11-6): a report keeps the server's pages, each
// signed by the log node with its request, and VerifyReport chains them:
// a page dropped (the first, the last, or one between), two pages
// swapped, a record removed from a page, a page's More or cursor
// changed, or a page signed by another key, is refused even when the
// maker signs the report again; the verified report counts its pages.
func TestReportPagesSigned(t *testing.T) {
	tm, rep := pagesReport(t)
	bob := tm.cl["bob"]
	v, err := bob.VerifyReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	if v.Pages < 2 || len(v.Records) < proto.MaxChainPage+20 {
		t.Fatalf("%d pages, %d records", v.Pages, len(v.Records))
	}
	alice := tm.ids["alice"].Sign
	_, stranger, _ := ed25519.GenerateKey(nil)
	for name, edit := range map[string]func(b *proto.ReportBody){
		"first page dropped": func(b *proto.ReportBody) { b.Pages = b.Pages[1:] },
		"last page dropped":  func(b *proto.ReportBody) { b.Pages = b.Pages[:len(b.Pages)-1] },
		"pages swapped":      func(b *proto.ReportBody) { b.Pages[0], b.Pages[1] = b.Pages[1], b.Pages[0] },
		"page repeated":      func(b *proto.ReportBody) { b.Pages = append(b.Pages[:1], b.Pages...) },
		"a record removed":   func(b *proto.ReportBody) { b.Pages[1].Records = b.Pages[1].Records[1:] },
		"more unset":         func(b *proto.ReportBody) { b.Pages[0].More = false },
		"next moved":         func(b *proto.ReportBody) { b.Pages[0].Next++ },
		"last page, more":    func(b *proto.ReportBody) { b.Pages[len(b.Pages)-1].More = true },
		"signed by a stranger": func(b *proto.ReportBody) {
			p := b.Pages[0]
			sum := proto.PageSummary(b.TeamID, b.Requester, b.Filter, b.Head, 0, nil, p)
			b.Pages[0].Sig = wire.Sign(stranger, proto.DomainReportPage, sum).Sig
		},
		"signed by the maker": func(b *proto.ReportBody) {
			p := b.Pages[0]
			sum := proto.PageSummary(b.TeamID, b.Requester, b.Filter, b.Head, 0, nil, p)
			b.Pages[0].Sig = wire.Sign(alice, proto.DomainReportPage, sum).Sig
		},
	} {
		if _, err := bob.VerifyReport(signedReport(t, rep, alice, edit)); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

// TestReportAlertsProven (T11-5): a decoy alert about carol, in a report
// of the decoy by alice, is proven in its batch's chain record: the
// report verifies and holds it; an edited alert, salt, slot or path, a
// batch record from another index, a record cut from its batch, or a
// batch's proofs out of step, is refused even when the maker signs the
// report again.
func TestReportAlertsProven(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	bait := tm.put(items.TierStandard, "bait")
	alice, bob := tm.cl["alice"], tm.cl["bob"]
	tm.syncAll()
	st := proto.Setting{Kind: proto.SettingDecoy, Seq: 1, Scope: "ops", Item: bait, Decoy: true}
	if r, err := alice.SignSetting(ctx(t), st); err != nil || r.Have != 1 {
		t.Fatalf("alice: %+v %v", r, err)
	}
	st.LogSize = alice.State().Seq
	if r, err := bob.SignSetting(ctx(t), st); err != nil || !r.Applied {
		t.Fatalf("bob: %+v %v", r, err)
	}
	if _, err := tm.cl["carol"].Request(ctx(t), bait, [16]byte{}, time.Hour, "deploy"); err != nil {
		t.Fatal(err)
	}
	tm.f.Advance(server.AlertBatchInterval)
	tm.cover()
	tm.syncAll()
	rep, err := alice.Report(ctx(t), chain.Filter{By: chain.ByItem, Item: bait})
	if err != nil {
		t.Fatal(err)
	}
	v, err := bob.VerifyReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	var at int = -1
	for j, b := range v.Batches {
		for _, a := range b.Alerts {
			if a.Rule == proto.RuleDecoy && a.Subject == tm.kid("carol") {
				at = j
			}
		}
	}
	if at < 0 {
		t.Fatalf("no decoy alert in %+v", v.Batches)
	}
	// The batch's place in the body.
	find := func(b *proto.ReportBody) *proto.ReportBatch {
		for i := range b.Pages {
			for j := range b.Pages[i].Batches {
				if len(b.Pages[i].Batches[j].Alerts) > 0 {
					return &b.Pages[i].Batches[j]
				}
			}
		}
		t.Fatal("no batch with alerts")
		return nil
	}
	alicek := tm.ids["alice"].Sign
	for name, edit := range map[string]func(b *proto.ReportBatch){
		"alert edited":       func(b *proto.ReportBatch) { b.Alerts[0].Count++ },
		"salt edited":        func(b *proto.ReportBatch) { b.Proofs[0].Salt[0] ^= 1 },
		"slot edited":        func(b *proto.ReportBatch) { b.Proofs[0].Slot ^= 1 },
		"path edited":        func(b *proto.ReportBatch) { b.Proofs[0].Path[5][0] ^= 1 },
		"record edited":      func(b *proto.ReportBatch) { b.Record[len(b.Record)-1] ^= 1 },
		"record proof cut":   func(b *proto.ReportBatch) { b.RecordProof = b.RecordProof[1:] },
		"another index":      func(b *proto.ReportBatch) { b.Index-- },
		"no record":          func(b *proto.ReportBatch) { b.Record = nil },
		"proofs out of step": func(b *proto.ReportBatch) { b.Proofs = nil },
	} {
		// The page signature covers the batch: also check the proofs
		// apart (checkReportBatch), as a dishonest server would sign them.
		b := signedReport(t, rep, alicek, func(r *proto.ReportBody) { edit(find(r)) })
		if _, err := bob.VerifyReport(b); err == nil {
			t.Errorf("%s: verified", name)
		}
		sg, _ := wire.UnmarshalSigned(b)
		body, err := proto.UnmarshalReportBody(sg.Body)
		if err != nil {
			continue // "proofs out of step" encodes zero proofs, still in step
		}
		ch, _ := proto.UnmarshalCoSigned(body.Head)
		rb := *find(&body)
		if _, err := checkReportBatch(rb, logChainRef(ch.Head, tm.teamID), body.Filter, tm.teamID); err == nil && name != "proofs out of step" {
			t.Errorf("%s: the batch checks", name)
		}
	}
}

// TestPageChainSplitBatch (T11-5, T11-6): a batch whose alerts run over
// two pages (the second part going on with the last page's token, with
// no record) is checked and merged, its proofs in step against the root
// of the first part's record; a second part carrying a record, one sent
// with no token (a repeated batch), or a part whose alert is proven in
// another batch, is refused.
func TestPageChainSplitBatch(t *testing.T) {
	team := [16]byte{3}
	item := [16]byte{9}
	f := chain.Filter{By: chain.ByItem, Item: item}
	ab := proto.AlertBatch{High: 1, Seed: [32]byte{4}}
	for i := range 3 {
		ab.Alerts = append(ab.Alerts, proto.Alert{TeamID: team, Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i + 1)},
			Item: item, Count: 1, Chain: 1})
	}
	tr := ab.Tree()
	recBody := proto.AlertBatchRecord{High: 1, Digest: tr.Root()}
	leaves := [][]byte{chain.Record{Kind: chain.KindVersion, Item: [16]byte{1}, V: 1}.Marshal(),
		chain.Record{Kind: chain.KindAlertBatch, Digest: tr.Root(), Body: recBody.Marshal()}.Marshal()}
	hashes := [][32]byte{chain.LeafHash(leaves[0]), chain.LeafHash(leaves[1])}
	ref := chain.Ref{Size: 2, Root: merkle.Root(hashes)}
	rp, err := merkle.InclusionProof(1, hashes)
	if err != nil {
		t.Fatal(err)
	}
	slots, _, _ := ab.Slots()
	proofs := []proto.BatchProof{ab.Prove(tr, slots[0]), ab.Prove(tr, slots[1]), ab.Prove(tr, slots[2])}
	pub, key, _ := ed25519.GenerateKey(nil)
	body := proto.ReportBody{TeamID: team, Requester: [32]byte{7}, Filter: f, Head: []byte("head")}
	token := make([]byte, proto.CursorTokenSize)
	token[0] = 1
	build := func(first, second proto.ReportBatch, tok []byte) []proto.ReportPage {
		p1 := proto.ReportPage{Batches: []proto.ReportBatch{first}, More: true, Next: 1, Token: tok}
		p1.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, f, body.Head, 0, nil, p1)).Sig
		p2 := proto.ReportPage{Batches: []proto.ReportBatch{second}, Next: 2}
		p2.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, f, body.Head, 1, tok, p2)).Sig
		return []proto.ReportPage{p1, p2}
	}
	run := func(pages []proto.ReportPage) (*pageChain, error) {
		pc := newPageChain(body, ref, []teamlog.Node{{Key: pub, Role: teamlog.RoleLog}})
		for _, p := range pages {
			if err := pc.add(p); err != nil {
				return pc, err
			}
		}
		return pc, pc.done()
	}
	first := proto.ReportBatch{Index: 1, Record: leaves[1], RecordProof: rp, Alerts: ab.Alerts[:2], Proofs: proofs[:2]}
	second := proto.ReportBatch{Index: 1, Alerts: ab.Alerts[2:], Proofs: proofs[2:]}
	pc, err := run(build(first, second, token))
	if err != nil || len(pc.batches) != 1 || len(pc.batches[0].Alerts) != 3 || len(pc.batches[0].Proofs) != 3 || pc.n != 3 {
		t.Fatalf("split: %v %+v", err, pc.batches)
	}
	withRecord := second
	withRecord.Record, withRecord.RecordProof = leaves[1], rp
	other := ab
	other.Seed[0]++
	otherProof := other.Prove(other.Tree(), slots[2])
	wrong := second
	wrong.Proofs = []proto.BatchProof{otherProof}
	for name, pages := range map[string][]proto.ReportPage{
		"second part with a record": build(first, withRecord, token),
		"no token":                  build(first, second, nil),
		"proven in another batch":   build(first, wrong, token),
	} {
		if _, err := run(pages); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestPageSignersLogOnly (T11-7): a report page is accepted only when a
// node of role RoleLog signed it, as CheckHeadSigners requires of heads;
// a front or shard node's signature over the same page is refused.
func TestPageSignersLogOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	body := proto.ReportBody{TeamID: [16]byte{1}, Requester: [32]byte{2}, Filter: chain.Filter{By: chain.ByScope, Scope: "ops"}, Head: []byte("head")}
	ref := chain.Ref{Size: 7}
	p := proto.ReportPage{Next: ref.Size}
	sum := proto.PageSummary(body.TeamID, body.Requester, body.Filter, body.Head, 0, nil, p)
	p.Sig = wire.Sign(priv, proto.DomainReportPage, sum).Sig
	for _, role := range []uint8{teamlog.RoleLog, teamlog.RoleFront, teamlog.RoleShard} {
		err := newPageChain(body, ref, []teamlog.Node{{Key: pub, Role: role}}).add(p)
		if (err == nil) != (role == teamlog.RoleLog) {
			t.Errorf("a page signed by a node of role %d: %v", role, err)
		}
	}
}

// TestPageChainCappedRows (T12-5): a by-item report's capped rows each
// prove a member's event on the item, within its page's range and in
// order, one per member and version a page; their counts sum by member
// and version over the pages. A row of another item, of a record not an
// event, out of its page's range, repeated on a page, or in a report not
// by item, is refused.
func TestPageChainCappedRows(t *testing.T) {
	team, item := [16]byte{3}, [16]byte{9}
	m, n := [32]byte{5}, [32]byte{6}
	recs := []chain.Record{
		{Kind: chain.KindEvent, Actor: m, Item: item, V: 1},
		{Kind: chain.KindEvent, Actor: n, Item: item, V: 1},
		{Kind: chain.KindEvent, Actor: m, Item: item, V: 2},
		{Kind: chain.KindEvent, Actor: m, Item: item, V: 1},
		{Kind: chain.KindVersion, Actor: m, Item: item, V: 3},
		{Kind: chain.KindEvent, Actor: m, Item: [16]byte{8}, V: 1},
	}
	var leaves [][]byte
	var hashes [][32]byte
	for _, r := range recs {
		leaves = append(leaves, r.Marshal())
		hashes = append(hashes, chain.LeafHash(r.Marshal()))
	}
	ref := chain.Ref{Size: uint64(len(recs)), Root: merkle.Root(hashes)}
	row := func(i uint64, k uint32) proto.CappedRow {
		p, err := merkle.InclusionProof(i, hashes)
		if err != nil {
			t.Fatal(err)
		}
		return proto.CappedRow{Leaf: proto.ChainLeaf{Index: i, Leaf: leaves[i], Proof: p}, K: k}
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	f := chain.Filter{By: chain.ByItem, Item: item}
	run := func(f chain.Filter, first, second []proto.CappedRow) (*pageChain, error) {
		body := proto.ReportBody{TeamID: team, Requester: [32]byte{7}, Filter: f, Head: []byte("head")}
		p1 := proto.ReportPage{Capped: first, More: true, Next: 3}
		p1.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, f, body.Head, 0, nil, p1)).Sig
		p2 := proto.ReportPage{Capped: second, Next: ref.Size}
		p2.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, f, body.Head, 3, nil, p2)).Sig
		pc := newPageChain(body, ref, []teamlog.Node{{Key: pub, Role: teamlog.RoleLog}})
		for _, p := range []proto.ReportPage{p1, p2} {
			if err := pc.add(p); err != nil {
				return pc, err
			}
		}
		return pc, pc.done()
	}
	pc, err := run(f, []proto.CappedRow{row(0, 4), row(1, 1), row(2, 2)}, []proto.CappedRow{row(3, 5)})
	if err != nil || len(pc.capped) != 3 || pc.n != 4 {
		t.Fatalf("rows: %v %+v", err, pc.capped)
	}
	for j, want := range []struct {
		index    uint64
		member   [32]byte
		v, total uint64
	}{{0, m, 1, 9}, {1, n, 1, 1}, {2, m, 2, 2}} {
		if c := pc.capped[j]; c.Index != want.index || c.First.Actor != want.member || c.First.V != want.v || c.K != want.total {
			t.Errorf("row %d: %+v, want %+v", j, c, want)
		}
	}
	for name, c := range map[string]struct {
		f             chain.Filter
		first, second []proto.CappedRow
	}{
		"another item":       {f, nil, []proto.CappedRow{row(5, 1)}},
		"not an event":       {f, nil, []proto.CappedRow{row(4, 1)}},
		"past its page":      {f, []proto.CappedRow{row(3, 1)}, nil},
		"before its page":    {f, nil, []proto.CappedRow{row(0, 1)}},
		"twice on a page":    {f, []proto.CappedRow{row(0, 1), row(1, 1)}, []proto.CappedRow{row(3, 1), row(3, 1)}},
		"a report by member": {chain.Filter{By: chain.ByMember, Member: m}, []proto.CappedRow{row(0, 1)}, nil},
	} {
		if _, err := run(c.f, c.first, c.second); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two rows of one member and version on one page (0 and 3 are both
	// m's version 1), each proven: refused.
	if _, err := runOne(t, key, pub, team, ref, f, []proto.CappedRow{row(0, 1), row(3, 1)}); err == nil {
		t.Error("one member and version twice on a page: accepted")
	}
}

// runOne runs a one-page report of rows through a pageChain.
func runOne(t *testing.T, key ed25519.PrivateKey, pub ed25519.PublicKey, team [16]byte, ref chain.Ref, f chain.Filter, rows []proto.CappedRow) (*pageChain, error) {
	t.Helper()
	body := proto.ReportBody{TeamID: team, Requester: [32]byte{7}, Filter: f, Head: []byte("head")}
	p := proto.ReportPage{Capped: rows, Next: ref.Size}
	p.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, f, body.Head, 0, nil, p)).Sig
	pc := newPageChain(body, ref, []teamlog.Node{{Key: pub, Role: teamlog.RoleLog}})
	if err := pc.add(p); err != nil {
		return pc, err
	}
	return pc, pc.done()
}

// TestPageChainRecordsBelowNext (final review M12): a page's records lie
// below its Next, as its capped rows do: a signed page that holds a
// record at or past it is refused, though the record is proven.
func TestPageChainRecordsBelowNext(t *testing.T) {
	team, item := [16]byte{3}, [16]byte{9}
	var leaves [][]byte
	var hashes [][32]byte
	for v := range uint64(3) {
		b := chain.Record{Kind: chain.KindVersion, Item: item, V: v + 1}.Marshal()
		leaves, hashes = append(leaves, b), append(hashes, chain.LeafHash(b))
	}
	ref := chain.Ref{Size: 3, Root: merkle.Root(hashes)}
	pub, key, _ := ed25519.GenerateKey(nil)
	body := proto.ReportBody{TeamID: team, Requester: [32]byte{7}, Filter: chain.Filter{By: chain.ByItem, Item: item}, Head: []byte("head")}
	for last, ok := range map[uint64]bool{1: true, 2: false} {
		p := proto.ReportPage{More: true, Next: 2}
		for _, i := range []uint64{0, last} {
			proof, err := merkle.InclusionProof(i, hashes)
			if err != nil {
				t.Fatal(err)
			}
			p.Records = append(p.Records, proto.ChainLeaf{Index: i, Leaf: leaves[i], Proof: proof})
		}
		p.Sig = wire.Sign(key, proto.DomainReportPage, proto.PageSummary(team, body.Requester, body.Filter, body.Head, 0, nil, p)).Sig
		err := newPageChain(body, ref, []teamlog.Node{{Key: pub, Role: teamlog.RoleLog}}).add(p)
		if (err == nil) != ok {
			t.Errorf("a record at %d on a page whose Next is 2: %v", last, err)
		}
	}
}
