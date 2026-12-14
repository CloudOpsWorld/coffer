package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/knock"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
)

// ---- fixtures ----

var testTeam = [16]byte{0xc0, 0xff, 0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

type edKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newEd(t testing.TB) edKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return edKey{pub, priv}
}

var (
	idPoolMu sync.Mutex
	idPool   []*identity.Identity
)

// ids returns n distinct identities, cached across tests (X-Wing key
// generation is not free). Tests never wipe them.
func ids(t testing.TB, n int) []*identity.Identity {
	t.Helper()
	idPoolMu.Lock()
	defer idPoolMu.Unlock()
	for len(idPool) < n {
		id, err := identity.New(testTeam)
		if err != nil {
			t.Fatal(err)
		}
		idPool = append(idPool, id)
	}
	return idPool[:n]
}

func kid(id *identity.Identity) [32]byte { return wire.KeyID(id.Public().Sign) }

type fx struct {
	t      *testing.T
	dir    string
	skey   []byte
	clk    *clock
	s      *Server
	node   edKey
	wit    edKey
	token  [32]byte
	bootK  []byte
	st     *teamlog.State // the clients' view of the log
	f1, f2 *identity.Identity
	m1, m2 *identity.Identity
	m3     *identity.Identity // never a member
	m4id   *identity.Identity // made on first use (m4)
	wits   map[[32]byte]*witness.Witness
	logf   func(format string, a ...any) // the server's Logf (nil: discarded)
}

func newFx(t *testing.T) *fx {
	t.Helper()
	is := ids(t, 5)
	f := &fx{t: t, dir: t.TempDir(), clk: &clock{t: time.Unix(1_800_000_000, 0)},
		node: newEd(t), wit: newEd(t), f1: is[0], f2: is[1], m1: is[2], m2: is[3], m3: is[4]}
	f.skey = make([]byte, 32)
	rand.Read(f.skey)
	var err error
	f.token, f.bootK, err = Init(f.dir, f.skey, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.open()
	return f
}

func (f *fx) open() {
	f.t.Helper()
	logf := f.logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s, err := New(Config{Dir: f.dir, NodeKey: f.node.priv, StorageKey: f.skey, Now: f.clk.Now, Logf: logf})
	if err != nil {
		f.t.Fatal(err)
	}
	f.s = s
	f.t.Cleanup(func() { s.Close() })
}

func (f *fx) reopen() {
	f.t.Helper()
	f.s.Close()
	f.open()
}

// call runs one request through the server's dispatcher.
func call(t testing.TB, s *Server, ss *session, typ uint16, body []byte) (resp []byte, perr *proto.Error, keep bool) {
	t.Helper()
	rt, rb, keep := s.handle(ss, typ, body)
	switch rt {
	case 0:
		return nil, nil, keep
	case proto.TypeError:
		e, err := proto.UnmarshalError(rb)
		if err != nil {
			t.Fatal(err)
		}
		return nil, e, keep
	case proto.Resp(typ):
		return rb, nil, keep
	}
	t.Fatalf("response type %#x to %d", rt, typ)
	return nil, nil, false
}

// ok calls and requires success (and, for a member or witness, that the
// session continues).
func (f *fx) ok(ss *session, typ uint16, body []byte) []byte {
	f.t.Helper()
	resp, perr, keep := call(f.t, f.s, ss, typ, body)
	if perr != nil || (!keep && typ != proto.TypeAppendLog) {
		f.t.Fatalf("request %d: %v (keep %v)", typ, perr, keep)
	}
	return resp
}

// refused calls and requires an Error with code.
func (f *fx) refused(ss *session, typ uint16, body []byte, code uint16) *proto.Error {
	f.t.Helper()
	_, perr, _ := call(f.t, f.s, ss, typ, body)
	if perr == nil || perr.Code != code {
		f.t.Fatalf("request %d: got %v, want code %d", typ, perr, code)
	}
	return perr
}

// closed calls and requires the session to be closed with no response.
func (f *fx) closed(ss *session, typ uint16, body []byte) {
	f.t.Helper()
	rt, _, keep := f.s.handle(ss, typ, body)
	if keep || rt != 0 {
		f.t.Fatalf("request %d: response %#x, keep %v; want a silent close", typ, rt, keep)
	}
}

func (f *fx) sess(id *identity.Identity) *session { return newSession(id.Public().Sign) }

// joinReq is id's JoinRequest for token, with its signed JoinClaim.
func joinReq(id *identity.Identity, token [32]byte, name string) []byte {
	pub := id.Public().Marshal()
	claim := proto.JoinClaim{TeamID: testTeam, TokenHash: sha256.Sum256(token[:]), Public: pub, Name: name}.Marshal()
	return proto.JoinRequest{Token: token, Public: pub, Name: name, Sig: wire.Sign(id.Sign, proto.DomainJoin, claim).Sig}.Marshal()
}

// inviteReq is an Invite request: the approval of token hash h until
// notAfter (Unix seconds) for scope, signed by id, and a fresh knock key.
func (f *fx) inviteReq(id *identity.Identity, h [32]byte, notAfter int64, scope string) []byte {
	a := proto.InviteApproval{TeamID: testTeam, TokenHash: h, NotAfter: notAfter, Scope: scope}.Marshal()
	k := make([]byte, proto.InviteKnockSize)
	rand.Read(k)
	return proto.Invite{Approval: wire.Sign(id.Sign, proto.DomainInvite, a).Marshal(), Knock: k}.Marshal()
}

func mkEntry(kind teamlog.Kind, body []byte, signers ...*identity.Identity) teamlog.Entry {
	e := teamlog.Entry{Kind: kind, Body: body}
	for _, s := range signers {
		e.Sigs = append(e.Sigs, wire.Sign(s.Sign, kind.Domain(), body))
	}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return e
}

func (f *fx) header() teamlog.Header {
	return teamlog.Header{TeamID: f.st.TeamID, Seq: f.st.Seq, Prev: f.st.LastHash, Proposer: kid(f.f1)}
}

func (f *fx) genesis(wits ...ed25519.PublicKey) teamlog.Entry {
	if len(wits) == 0 {
		wits = []ed25519.PublicKey{f.wit.pub}
	}
	g := teamlog.Genesis{
		Header: teamlog.Header{TeamID: testTeam, Proposer: kid(f.f1)},
		Name:   "acme",
		Founders: [2]teamlog.Founder{
			{Public: f.f1.Public(), Name: "alice"},
			{Public: f.f2.Public(), Name: "bob"},
		},
		Nodes:     []teamlog.Node{{Key: f.node.pub, Role: teamlog.RoleLog, Addr: "127.0.0.1:7000"}},
		Witnesses: wits,
		Quorum:    1,
		KnockPort: 7000,
		Created:   f.clk.Now().Unix(),
	}
	return mkEntry(teamlog.KindGenesis, g.Marshal(), f.f1, f.f2)
}

// apply appends e through the server as f1 and mirrors it in f.st.
func (f *fx) apply(e teamlog.Entry) {
	f.t.Helper()
	ns, err := teamlog.Apply(f.st, e)
	if err != nil {
		f.t.Fatalf("client-side apply %v: %v", e.Kind, err)
	}
	f.ok(f.sess(f.f1), proto.TypeAppendLog, e.Marshal())
	f.st = ns
}

// boot runs the bootstrap and the genesis as f1.
func (f *fx) boot() {
	f.t.Helper()
	ss := f.sess(f.f1)
	f.ok(ss, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
	g := f.genesis()
	f.ok(ss, proto.TypeAppendLog, g.Marshal())
	st, err := teamlog.Apply(nil, g)
	if err != nil {
		f.t.Fatal(err)
	}
	f.st = st
}

func (f *fx) scope(name string) {
	f.apply(mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: f.header(), Scope: name}.Marshal(), f.f1, f.f2))
}

// addMember admits id to scope. A new key comes through a used invite
// (ruling R43): unless it holds one already, one is registered and used
// for it directly in the store (no caps, no mail), and retired once the
// admission is in (its knock key does not linger on the listener).
func (f *fx) addMember(id *identity.Identity, name, scope string) {
	f.t.Helper()
	var made *[32]byte
	if _, ok := f.s.cur.Members[kid(id)]; !ok {
		if rec, err := f.s.st.InviteOf(kid(id)); err != nil || rec.AdmittedAt != 0 {
			h := f.inviteUsed(id, scope)
			made = &h
		}
	}
	f.apply(mkEntry(teamlog.KindMemberAdd, teamlog.MemberAdd{Header: f.header(), Member: id.Public(), Name: name, Scope: scope}.Marshal(), f.f1, f.f2))
	if made != nil {
		if err := f.s.st.CancelInvite(*made); err != nil {
			f.t.Fatal(err)
		}
		f.s.mu.Lock()
		f.s.publishKeys(f.clk.Now())
		f.s.mu.Unlock()
	}
}

func (f *fx) removeMember(id *identity.Identity, scope string) {
	f.apply(mkEntry(teamlog.KindMemberRemove, teamlog.MemberRemove{Header: f.header(), Key: kid(id), Scope: scope}.Marshal(), f.f1, f.f2))
}

// team: genesis, scopes ops and eng, m1 and m2 in ops.
func (f *fx) team() {
	f.boot()
	f.scope("ops")
	f.scope("eng")
	f.addMember(f.m1, "m1", "ops")
	f.addMember(f.m2, "m2", "ops")
}

// handleConn is an in-process witness.Conn: each frame goes through the
// server's dispatcher, as one session.
type handleConn struct {
	s    *Server
	ss   *session
	rt   uint16
	rb   []byte
	full bool
}

func (c *handleConn) SetDeadline(time.Time) error { return nil }

func (c *handleConn) WriteFrame(typ uint16, body []byte) error {
	rt, rb, _ := c.s.handle(c.ss, typ, body)
	if rt == 0 {
		return errors.New("session closed")
	}
	c.rt, c.rb, c.full = rt, rb, true
	return nil
}

func (c *handleConn) ReadFrame() (uint16, []byte, error) {
	if !c.full {
		return 0, nil, errors.New("no response")
	}
	c.full = false
	return c.rt, c.rb, nil
}

// cosign runs one Step of the real witness (package witness, R4) with key
// w against the server: it verifies the log itself and co-signs the
// candidate. Each key keeps its witness (and directory) for the test.
// It returns whether the candidate it saw was published.
func (f *fx) cosign(w edKey) bool {
	f.t.Helper()
	hs, err := proto.UnmarshalHeads(f.ok(f.sess(f.f1), proto.TypeGetHead, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	if hs.Candidate == nil {
		f.t.Fatal("no candidate head")
	}
	id := wire.KeyID(w.pub)
	wt := f.wits[id]
	if wt == nil {
		if wt, err = witness.New(f.t.TempDir(), w.priv); err != nil {
			f.t.Fatal(err)
		}
		wt.Now, wt.Logf = f.clk.Now, f.t.Logf
		if err := wt.Pin(f.st.TeamID, f.st.GenesisHash); err != nil {
			f.t.Fatal(err)
		}
		if f.wits == nil {
			f.wits = make(map[[32]byte]*witness.Witness)
		}
		f.wits[id] = wt
		f.t.Cleanup(func() { wt.Close() })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := wt.Step(ctx, &handleConn{s: f.s, ss: newSession(w.pub)}); err != nil && !errors.Is(err, witness.ErrRetired) {
		f.t.Fatalf("witness: %v", err)
	}
	after, err := proto.UnmarshalHeads(f.ok(f.sess(f.f1), proto.TypeGetHead, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return after.Published != nil && after.Published.Head == hs.Candidate.Head
}

func (f *fx) sync(id *identity.Identity, since, cursor uint64) proto.SyncResp {
	f.t.Helper()
	r, err := proto.UnmarshalSyncResp(f.ok(f.sess(id), proto.TypeSync, proto.Sync{SinceSize: since, Cursor: cursor}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// knockKeysIn returns the knock keys in id's mailbox, opened.
func (f *fx) knockKeysIn(id *identity.Identity) [][]byte {
	f.t.Helper()
	var out [][]byte
	for _, m := range f.sync(id, 0, 0).Mail {
		if m.Kind != proto.MailKnockKey {
			continue
		}
		sl, err := proto.UnmarshalSealed(m.Body)
		if err != nil {
			f.t.Fatal(err)
		}
		k, err := id.Open(proto.InfoKnock, sl.Sealed)
		if err != nil {
			f.t.Fatalf("knock key not sealed to its member: %v", err)
		}
		out = append(out, k)
	}
	return out
}

func (f *fx) admins() []identity.Public { return []identity.Public{f.f1.Public(), f.f2.Public()} }

// putItem creates version 1 of item in scope as f1 and returns it.
func (f *fx) putItem(item [16]byte, scope string, tier items.Tier) items.Built {
	f.t.Helper()
	b := f.newVersion(item, scope, 1, tier, []byte("secret content"), f.f1)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(b, nil))
	return b
}

// newVersion builds version v of item for the scope's admins with the
// scope's policy k, both on the server's state now.
func (f *fx) newVersion(item [16]byte, scope string, v uint64, tier items.Tier, content []byte, author *identity.Identity) items.Built {
	f.t.Helper()
	k, admins := uint8(1), f.admins()
	if f.s.cur != nil {
		k, admins = f.s.cur.Policy(scope, uint8(tier)).K, nil
		for _, id := range f.s.cur.ScopeAdmins(scope) {
			admins = append(admins, f.s.cur.Members[id].Public)
		}
	}
	b, err := items.NewVersion(testTeam, item, scope, v, tier, content, k, admins, author)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// putReq is the PutVersion of b, editing under the grant id edit (nil:
// none).
func (f *fx) putReq(b items.Built, edit *[16]byte) []byte {
	f.t.Helper()
	r := proto.PutVersion{Version: b.Signed.Marshal(), Def: b.Def.Marshal(), W: b.Version.W}
	for _, s := range b.Shares {
		r.Shares = append(r.Shares, s.Marshal())
	}
	if edit != nil {
		r.EditGrant = *edit
	}
	return r.Marshal()
}

// recFor is id's epoch-0 share record in b (zero if it holds none).
func recFor(b items.Built, id *identity.Identity) items.ShareRecord {
	for _, s := range b.Shares {
		if r, err := items.UnmarshalShareRecord(s.Body); err == nil && r.Holder == kid(id) {
			return r
		}
	}
	return items.ShareRecord{}
}

// approve has approver approve grantee for ver, posts it, and returns the
// signed approval.
func (f *fx) approve(ver items.Built, approver, grantee *identity.Identity, uses uint32, rights uint8, d time.Duration) (wire.Signed, [16]byte) {
	f.t.Helper()
	s, envs, id := f.mkApprovalEnv(ver, approver, grantee, uses, rights, d)
	f.ok(f.sess(approver), proto.TypePostApproval, proto.Reasoned{Signed: s.Marshal(), Envelopes: envs}.Marshal())
	return s, id
}

// mkApproval is mkApprovalEnv without the reason envelopes (posted so, the
// reason is unreadable to everyone, which the server accepts).
func (f *fx) mkApproval(ver items.Built, approver, grantee *identity.Identity, uses uint32, rights uint8, d time.Duration) (wire.Signed, [16]byte) {
	s, _, id := f.mkApprovalEnv(ver, approver, grantee, uses, rights, d)
	return s, id
}

// mkApprovalEnv builds an approval whose reason "on call" is sealed to the
// grantee and the scope's admins, with its envelopes.
func (f *fx) mkApprovalEnv(ver items.Built, approver, grantee *identity.Identity, uses uint32, rights uint8, d time.Duration) (wire.Signed, []items.Envelope, [16]byte) {
	f.t.Helper()
	var rid [16]byte
	rand.Read(rid[:])
	now := f.clk.Now()
	app := items.Approval{RequestID: rid, NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(d).Unix(), Uses: uses, Rights: rights}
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

func (f *fx) fetchW(id *identity.Identity, grant [16]byte) ([]byte, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeFetchW, proto.GrantID{ID: grant}.Marshal())
	if perr != nil {
		return nil, perr
	}
	sl, err := proto.UnmarshalSealed(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	return sl.Sealed, nil
}

// ---- network harness ----

type testNet struct {
	addr   string
	cancel context.CancelFunc
	done   chan error
}

func (f *fx) serve() *testNet {
	f.t.Helper()
	ln, err := transport.Listen("127.0.0.1:0", f.s.TLSConfig(), knock.NewChecker(f.s.KnockKeys))
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &testNet{addr: ln.Addr().String(), cancel: cancel, done: make(chan error, 1)}
	go func() { n.done <- f.s.Serve(ctx, ln) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case err := <-n.done:
			if err != nil {
				f.t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			f.t.Error("Serve did not return")
		}
	})
	return n
}

func (f *fx) dial(n *testNet, key ed25519.PrivateKey, knockKey []byte) (*transport.Conn, error) {
	cfg := transport.ClientTLS(key, func(pub ed25519.PublicKey) error {
		if !pub.Equal(f.node.pub) {
			return errors.New("not our node")
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return transport.Dial(ctx, n.addr, cfg, knockKey)
}

// rt does one request over a connection.
func rt(t *testing.T, c *transport.Conn, typ uint16, body []byte) ([]byte, *proto.Error, error) {
	t.Helper()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.WriteFrame(typ, body); err != nil {
		return nil, nil, err
	}
	rtyp, rb, err := c.ReadFrame()
	if err != nil {
		return nil, nil, err
	}
	if rtyp == proto.TypeError {
		e, err := proto.UnmarshalError(rb)
		return nil, e, err
	}
	if rtyp != proto.Resp(typ) {
		t.Fatalf("response type %#x", rtyp)
	}
	return rb, nil, nil
}

// ---- tests ----

// TestBootstrapOnlyGenesis: before genesis a client needs the bootstrap
// token, and then may only append the genesis entry; everything else
// closes the session.
func TestBootstrapOnlyGenesis(t *testing.T) {
	f := newFx(t)
	sync := proto.Sync{}.Marshal()

	// No token: nothing at all.
	f.closed(f.sess(f.f1), proto.TypeSync, sync)
	f.closed(f.sess(f.f1), proto.TypeAppendLog, f.genesis().Marshal())

	// A wrong token is refused and closes the session.
	ss := f.sess(f.f1)
	_, perr, keep := call(t, f.s, ss, proto.TypeBootstrap, proto.Bootstrap{Token: [32]byte{1}}.Marshal())
	if perr == nil || keep {
		t.Fatalf("wrong token: %v keep %v", perr, keep)
	}

	// With the token: Sync and every other op still close the session.
	for _, typ := range []uint16{proto.TypeSync, proto.TypeGetHead, proto.TypeGetLog, proto.TypeFetchW, proto.TypeInvite} {
		ss := f.sess(f.f1)
		f.ok(ss, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
		body := make([]byte, 0)
		if n, _ := proto.MaxBody(typ); n > 0 {
			body = make([]byte, min(n, 16))
		}
		f.closed(ss, typ, body)
	}

	// One Bootstrap per session: a second one closes it.
	ss = f.sess(f.f1)
	f.ok(ss, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
	f.closed(ss, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())

	// A non-genesis entry is refused, nothing is stored, and the session
	// ends after its one AppendLog attempt.
	booted := func() *session {
		ss := f.sess(f.f1)
		f.ok(ss, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
		return ss
	}
	ss = booted()
	bad := mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: teamlog.Header{TeamID: testTeam, Proposer: kid(f.f1)}, Scope: "x"}.Marshal(), f.f1, f.f2)
	if _, perr, keep := call(t, f.s, ss, proto.TypeAppendLog, bad.Marshal()); perr == nil || perr.Code != proto.CodeRefused || keep {
		t.Fatalf("non-genesis: %v keep %v", perr, keep)
	}
	f.closed(ss, proto.TypeAppendLog, f.genesis().Marshal())
	ss = booted()
	// A genesis that does not list this server as the log node is refused:
	// it could never publish a head.
	other := newEd(t)
	g := teamlog.Genesis{
		Header: teamlog.Header{TeamID: testTeam, Proposer: kid(f.f1)}, Name: "acme",
		Founders:  [2]teamlog.Founder{{Public: f.f1.Public(), Name: "alice"}, {Public: f.f2.Public(), Name: "bob"}},
		Nodes:     []teamlog.Node{{Key: other.pub, Role: teamlog.RoleLog, Addr: "127.0.0.1:1"}},
		Witnesses: []ed25519.PublicKey{f.wit.pub}, Quorum: 1, KnockPort: 7000, Created: 1,
	}
	f.refused(ss, proto.TypeAppendLog, mkEntry(teamlog.KindGenesis, g.Marshal(), f.f1, f.f2).Marshal(), proto.CodeRefused)
	if n := f.s.st.LogLen(); n != 0 {
		t.Fatalf("log has %d entries", n)
	}
	ss = booted()
	if _, perr, keep := call(t, f.s, ss, proto.TypeAppendLog, f.genesis().Marshal()); perr != nil || keep {
		t.Fatalf("genesis: %v keep %v (the bootstrap session ends after it)", perr, keep)
	}

	// After genesis the token is dead: Bootstrap closes the session.
	f.closed(f.sess(f.m3), proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
	f.closed(f.sess(f.f1), proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
}

// TestBootstrapOverTheNetwork runs the bootstrap through the real
// listener: a bootstrap client cannot Sync, appends genesis, then finds
// the team knock key in its mailbox and reconnects with it.
func TestBootstrapOverTheNetwork(t *testing.T) {
	f := newFx(t)
	n := f.serve()

	c, err := f.dial(n, f.f1.Sign, f.bootK)
	if err != nil {
		t.Fatal(err)
	}
	if _, perr, err := rt(t, c, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal()); err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	if _, _, err := rt(t, c, proto.TypeSync, proto.Sync{}.Marshal()); err == nil {
		t.Fatal("a bootstrap session could Sync")
	}
	c.Close()

	c, err = f.dial(n, f.f1.Sign, f.bootK)
	if err != nil {
		t.Fatal(err)
	}
	rt(t, c, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal())
	resp, perr, err := rt(t, c, proto.TypeAppendLog, f.genesis().Marshal())
	if err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	if ix, _ := proto.UnmarshalIndex(resp); ix.Index != 0 {
		t.Fatalf("genesis index %d", ix.Index)
	}
	c.Close()

	// The founder reconnects (the bootstrap knock key stays valid for 24 h)
	// and finds the team knock key sealed to it.
	c, err = f.dial(n, f.f2.Sign, f.bootK)
	if err != nil {
		t.Fatal(err)
	}
	resp, perr, err = rt(t, c, proto.TypeSync, proto.Sync{}.Marshal())
	if err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	c.Close()
	sr, _ := proto.UnmarshalSyncResp(resp)
	if len(sr.Mail) != 1 || sr.Mail[0].Kind != proto.MailKnockKey {
		t.Fatalf("mailbox: %+v", sr.Mail)
	}
	sl, _ := proto.UnmarshalSealed(sr.Mail[0].Body)
	k, err := f.f2.Open(proto.InfoKnock, sl.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k, f.bootK) {
		t.Fatal("the team knock key is the bootstrap key")
	}
	c, err = f.dial(n, f.f2.Sign, k)
	if err != nil {
		t.Fatalf("dial with the team knock key: %v", err)
	}
	if _, perr, err := rt(t, c, proto.TypeSync, proto.Sync{}.Marshal()); err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	c.Close()
}

// TestAppendLogEnforcesRules: an entry teamlog.Apply refuses gets an
// error, and nothing is stored.
func TestAppendLogEnforcesRules(t *testing.T) {
	f := newFx(t)
	f.boot()
	f.scope("ops")
	f.inviteUsed(f.m1, "ops") // R43: the refusals below are Apply's
	n := f.s.st.LogLen()
	ss := f.sess(f.f1)
	// One signature where the rule needs two.
	one := mkEntry(teamlog.KindMemberAdd, teamlog.MemberAdd{Header: f.header(), Member: f.m1.Public(), Name: "m1", Scope: "ops"}.Marshal(), f.f1)
	f.refused(ss, proto.TypeAppendLog, one.Marshal(), proto.CodeRefused)
	// The right signatures at the wrong position (a replay).
	h := f.header()
	h.Seq--
	replay := mkEntry(teamlog.KindMemberAdd, teamlog.MemberAdd{Header: h, Member: f.m1.Public(), Name: "m1", Scope: "ops"}.Marshal(), f.f1, f.f2)
	f.refused(ss, proto.TypeAppendLog, replay.Marshal(), proto.CodeRefused)
	// Not canonical: a trailing byte.
	good := mkEntry(teamlog.KindMemberAdd, teamlog.MemberAdd{Header: f.header(), Member: f.m1.Public(), Name: "m1", Scope: "ops"}.Marshal(), f.f1, f.f2)
	f.refused(ss, proto.TypeAppendLog, append(good.Marshal(), 0), proto.CodeMalformed)
	// A member who is not an admin may submit a fully signed entry, but not
	// a badly signed one.
	if got := f.s.st.LogLen(); got != n {
		t.Fatalf("log grew to %d after refusals", got)
	}
	f.apply(good)
	if got := f.s.st.LogLen(); got != n+1 {
		t.Fatalf("log %d", got)
	}
}

func TestFetchWRules(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x17}
	ver := f.putItem(item, "ops", items.TierStandard)

	// No grant.
	if _, perr := f.fetchW(f.m1, [16]byte{1, 2, 3}); perr == nil || perr.Code != proto.CodeNoGrant {
		t.Fatalf("no grant: %v", perr)
	}

	// A valid grant: W comes back sealed to the grantee only.
	_, g := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	sealed, perr := f.fetchW(f.m1, g)
	if perr != nil {
		t.Fatal(perr)
	}
	if bytes.Contains(sealed, ver.Version.W) {
		t.Fatal("W in the clear")
	}
	w, err := f.m1.Open(proto.InfoW, sealed)
	if err != nil || !bytes.Equal(w, ver.Version.W) {
		t.Fatalf("grantee opens W: %v", err)
	}
	for _, other := range []*identity.Identity{f.m2, f.f1, f.f2} {
		if _, err := other.Open(proto.InfoW, sealed); err == nil {
			t.Fatal("someone else opened the sealed W")
		}
	}
	// The grant is the grantee's: another member cannot use it.
	if _, perr := f.fetchW(f.m2, g); perr == nil || perr.Code != proto.CodeNoGrant {
		t.Fatalf("another member's grant: %v", perr)
	}

	// Expired.
	_, short := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Minute)
	f.clk.Add(2 * time.Minute)
	if _, perr := f.fetchW(f.m1, short); perr == nil || perr.Code != proto.CodeExpired {
		t.Fatalf("expired: %v", perr)
	}

	// Revoked.
	_, rv := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: rv}.Marshal())
	if _, perr := f.fetchW(f.m1, rv); perr == nil || perr.Code != proto.CodeRevoked {
		t.Fatalf("revoked: %v", perr)
	}
	// A member who is neither grantee nor admin cannot revoke.
	_, g2 := f.approve(ver, f.f2, f.m1, 5, items.RightsUse, time.Hour)
	f.refused(f.sess(f.m2), proto.TypeRevoke, proto.GrantID{ID: g2}.Marshal(), proto.CodeNotAdmin)

	// Uses exhausted.
	_, once := f.approve(ver, f.f2, f.m1, 1, items.RightsUse, time.Hour)
	if _, perr := f.fetchW(f.m1, once); perr != nil {
		t.Fatal(perr)
	}
	if _, perr := f.fetchW(f.m1, once); perr == nil || perr.Code != proto.CodeExhausted {
		t.Fatalf("exhausted: %v", perr)
	}

	// Self-approved: refused when posted, and refused by FetchW even if it
	// reached the store some other way.
	self, sid := f.mkApproval(ver, f.f1, f.f1, 5, items.RightsUse, time.Hour)
	f.refused(f.sess(f.f1), proto.TypePostApproval, proto.Reasoned{Signed: self.Marshal()}.Marshal(), proto.CodeSelfApproval)
	if err := f.s.st.PutApproval(grantRecord(t, self)); err != nil {
		t.Fatal(err)
	}
	if _, perr := f.fetchW(f.f1, sid); perr == nil || perr.Code != proto.CodeSelfApproval {
		t.Fatalf("self-approved: %v", perr)
	}
	// An approval from a non-admin is refused.
	bad, _ := f.mkApprovalBy(ver.Version, f.m2, f.m1)
	f.refused(f.sess(f.m2), proto.TypePostApproval, proto.Reasoned{Signed: bad.Marshal()}.Marshal(), proto.CodeNotAdmin)
}

// mkApprovalBy forges an approval by a non-admin (who holds no share): it
// signs the body directly.
func (f *fx) mkApprovalBy(ver items.Version, signer, grantee *identity.Identity) (wire.Signed, [16]byte) {
	var rid [16]byte
	rand.Read(rid[:])
	id := items.GrantIDFor(ver.TeamID, rid, ver.ItemID, kid(grantee), ver.V)
	share, _ := identity.SealTo(grantee.Public().Enc, "x", make([]byte, 33))
	now := f.clk.Now()
	app := items.Approval{GrantID: id, RequestID: rid, TeamID: ver.TeamID, ItemID: ver.ItemID, V: ver.V, Tier: ver.Tier, Scope: ver.Scope,
		Grantee: kid(grantee), K: 1, NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(time.Hour).Unix(),
		Uses: 1, Rights: items.RightsUse, ReasonC: make([]byte, 61), Approver: kid(signer), ShareToGrantee: share}
	return wire.Sign(signer.Sign, items.DomainApproval, app.Marshal()), id
}

// TestFetchWRefusesSupersededVersion (R41): once v2 is current, a grant
// for v1 no longer releases W, even inside its window, and the refusal
// does not spend a use; a grant for v2 does.
func TestFetchWRefusesSupersededVersion(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x1a}
	v1 := f.putItem(item, "ops", items.TierStandard)
	_, once := f.approve(v1, f.f2, f.m1, 1, items.RightsUse, time.Hour)
	_, unl := f.approve(v1, f.f2, f.m1, 0, items.RightsUse, time.Hour)
	if _, perr := f.fetchW(f.m1, unl); perr != nil {
		t.Fatal(perr)
	}
	v2 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited"), f.f1)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(v2, nil))
	for _, g := range [][16]byte{once, unl} {
		if _, perr := f.fetchW(f.m1, g); perr == nil || perr.Code != proto.CodeSuperseded {
			t.Fatalf("grant for v1 after v2: %v, want CodeSuperseded", perr)
		}
	}
	if gr, err := f.s.st.Grant(once); err != nil || gr.Uses != 0 {
		t.Fatalf("the refused fetch spent a use: %v %+v", err, gr)
	}
	_, g2 := f.approve(v2, f.f2, f.m1, 1, items.RightsUse, time.Hour)
	if _, perr := f.fetchW(f.m1, g2); perr != nil {
		t.Fatalf("grant for v2: %v", perr)
	}
}

func TestFetchWRecordsRelease(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x18}, "ops", items.TierSensitive)
	_, g := f.approve(ver, f.f2, f.m1, 3, items.RightsUse, time.Hour)
	if rs, _ := f.s.st.Releases(g); len(rs) != 0 {
		t.Fatalf("releases before use: %d", len(rs))
	}
	if _, perr := f.fetchW(f.m1, g); perr != nil {
		t.Fatal(perr)
	}
	rs, err := f.s.st.Releases(g)
	if err != nil || len(rs) != 1 {
		t.Fatalf("releases: %v %d", err, len(rs))
	}
	if rs[0].Member != kid(f.m1) || rs[0].V != 1 || rs[0].Time != f.clk.Now().Unix() {
		t.Fatalf("release: %+v", rs[0])
	}
	// The record survives a restart, and so does the use count.
	f.reopen()
	if gr, err := f.s.st.Grant(g); err != nil || gr.Uses != 1 {
		t.Fatalf("after restart: %v %+v", err, gr)
	}
}

// TestFetchWConcurrentSingleUse: two concurrent fetches of a one-use
// grant release W exactly once.
func TestFetchWConcurrentSingleUse(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x19}, "ops", items.TierStandard)
	for round := 0; round < 5; round++ {
		_, g := f.approve(ver, f.f2, f.m1, 1, items.RightsUse, time.Hour)
		var wg sync.WaitGroup
		errs := make([]*proto.Error, 4)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypeFetchW, proto.GrantID{ID: g}.Marshal())
				errs[i] = perr
			}()
		}
		wg.Wait()
		ok := 0
		for _, e := range errs {
			if e == nil {
				ok++
			} else if e.Code != proto.CodeExhausted {
				t.Fatal(e)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d releases", round, ok)
		}
	}
}

func TestKnockKeyRotatesOnRemoval(t *testing.T) {
	f := newFx(t)
	f.team()
	keys0 := f.s.KnockKeys()
	if len(keys0) != 2 || !bytes.Equal(keys0[1], f.bootK) {
		t.Fatalf("after genesis: %d keys", len(keys0))
	}
	k1 := keys0[0]
	if got := f.knockKeysIn(f.f1); len(got) != 1 || !bytes.Equal(got[0], k1) {
		t.Fatal("founder did not get the team knock key")
	}
	// The bootstrap key lapses 24 h after genesis.
	f.clk.Add(25 * time.Hour)
	f.s.tick(f.clk.Now())
	if ks := f.s.KnockKeys(); len(ks) != 1 || !bytes.Equal(ks[0], k1) {
		t.Fatalf("after 25 h: %d keys", len(ks))
	}

	// A removal rotates the key within an hour; removals in the same hour
	// share one rotation.
	f.removeMember(f.m2, "ops")
	f.s.tick(f.clk.Add(time.Minute))
	if ks := f.s.KnockKeys(); len(ks) != 1 {
		t.Fatal("rotated at once; removals in the same window should share one rotation")
	}
	f.s.tick(f.clk.Add(58 * time.Minute))
	ks := f.s.KnockKeys()
	if len(ks) != 2 || bytes.Equal(ks[0], k1) || !bytes.Equal(ks[1], k1) {
		t.Fatalf("after removal: %d keys", len(ks))
	}
	k2 := ks[0]
	if got := f.knockKeysIn(f.m1); len(got) != 1 || !bytes.Equal(got[0], k2) {
		t.Fatal("remaining member did not get the new key")
	}
	if got := f.s.st.MailNext(kid(f.m2)); got != 0 {
		// m2 never got a knock key mail after its removal (it had none before).
		t.Fatalf("removed member's mailbox has %d items", got)
	}
	// The old key stays valid for 24 h, then goes.
	f.s.tick(f.clk.Add(23 * time.Hour))
	if len(f.s.KnockKeys()) != 2 {
		t.Fatal("old key dropped before 24 h")
	}
	f.s.tick(f.clk.Add(2 * time.Hour))
	if ks := f.s.KnockKeys(); len(ks) != 1 || !bytes.Equal(ks[0], k2) {
		t.Fatal("old key kept past 24 h")
	}
	// Every 30 days regardless.
	f.s.tick(f.clk.Add(30 * 24 * time.Hour))
	if ks := f.s.KnockKeys(); bytes.Equal(ks[0], k2) {
		t.Fatal("no 30-day rotation")
	}
	// The keys survive a restart.
	before := [][]byte{bytes.Clone(f.s.KnockKeys()[0])} // Close wipes the published keys
	f.reopen()
	if after := f.s.KnockKeys(); len(after) == 0 || !bytes.Equal(after[0], before[0]) {
		t.Fatal("knock keys lost on restart")
	}
}

func TestRemovedMemberRefusedAtTLS(t *testing.T) {
	f := newFx(t)
	f.team()
	f.removeMember(f.m2, "ops")
	n := f.serve()
	k := f.s.KnockKeys()[0]

	if err := f.s.PeerCheck(f.m2.Public().Sign); err == nil {
		t.Fatal("PeerCheck admits a removed member")
	}
	if c, err := f.dial(n, f.m2.Sign, k); err == nil {
		c.Close()
		t.Fatal("removed member completed TLS")
	}
	// A stranger is refused while no invite is open.
	if c, err := f.dial(n, f.m3.Sign, k); err == nil {
		c.Close()
		t.Fatal("stranger completed TLS with no open invite")
	}
	// A current member connects and syncs.
	c, err := f.dial(n, f.m1.Sign, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, perr, err := rt(t, c, proto.TypeSync, proto.Sync{}.Marshal()); err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	c.Close()

	// With an open invite, a stranger reaches a restricted session, but a
	// removed member is still refused at TLS.
	f.ok(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, [32]byte{9}, f.clk.Now().Add(time.Hour).Unix(), ""))
	if c, err := f.dial(n, f.m2.Sign, k); err == nil {
		c.Close()
		t.Fatal("removed member completed TLS while an invite is open")
	}
	c, err = f.dial(n, f.m3.Sign, k)
	if err != nil {
		t.Fatalf("stranger with an open invite: %v", err)
	}
	if _, _, err := rt(t, c, proto.TypeSync, proto.Sync{}.Marshal()); err == nil {
		t.Fatal("restricted session could Sync")
	}
	c.Close()
}

// TestRestrictedSession (R3): a non-member may only send JoinRequest with
// an unused invite token; any other frame closes the session.
func TestRestrictedSession(t *testing.T) {
	f := newFx(t)
	f.team()
	stranger := f.sess(f.m3)
	f.closed(stranger, proto.TypeSync, proto.Sync{}.Marshal())
	f.closed(f.sess(f.m3), proto.TypeGetHead, nil)
	f.closed(f.sess(f.m3), proto.TypeCoSign, proto.Blob{Data: []byte{1}}.Marshal())

	var token [32]byte
	rand.Read(token[:])
	h := sha256.Sum256(token[:])
	f.refused(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, h, f.clk.Now().Add(time.Hour).Unix(), ""), proto.CodeNotAdmin)
	f.refused(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.f1, h, f.clk.Now().Add(time.Hour).Unix(), ""), proto.CodeRefused)
	inv := f.inviteReq(f.f1, h, f.clk.Now().Add(time.Hour).Unix(), "")
	f.ok(f.sess(f.f1), proto.TypeInvite, inv)

	join := func(id *identity.Identity, tok [32]byte) ([]byte, *proto.Error, bool) {
		return call(t, f.s, f.sess(id), proto.TypeJoinRequest,
			joinReq(id, tok, "dana"))
	}
	if _, perr, keep := join(f.m3, [32]byte{1}); perr == nil || perr.Code != proto.CodeNotFound || keep {
		t.Fatalf("bad token: %v keep %v", perr, keep)
	}
	// The identity must be the TLS key's.
	_, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest,
		joinReq(f.m1, token, "dana"))
	if perr == nil || perr.Code != proto.CodeRefused {
		t.Fatalf("someone else's identity: %v", perr)
	}
	if _, perr, keep := join(f.m3, token); perr != nil || keep {
		t.Fatalf("join: %v keep %v", perr, keep)
	}
	if _, perr, _ := join(f.m3, token); perr == nil {
		t.Fatal("token used twice")
	}
	for _, adm := range []*identity.Identity{f.f1, f.f2} {
		found := false
		for _, m := range f.sync(adm, 0, 0).Mail {
			if m.Kind == proto.MailJoin {
				j, err := proto.UnmarshalJoin(m.Body)
				found = err == nil && bytes.Equal(j.Public, f.m3.Public().Marshal()) && j.Name == "dana"
			}
		}
		if !found {
			t.Fatal("team admin did not get the join request")
		}
	}
	// Members may not send JoinRequest.
	f.closed(f.sess(f.m1), proto.TypeJoinRequest, joinReq(f.m1, token, "x"))
}

// TestPutVersionCreationUnique (N11): an item id can be created once, in
// one scope; a create with an id in use anywhere is a conflict.
func TestPutVersionCreationUnique(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x20}
	f.putItem(item, "ops", items.TierStandard)
	for _, scope := range []string{"ops", "eng"} {
		ver := f.newVersion(item, scope, 1, items.TierStandard, []byte("other"), f.f2)
		f.refused(f.sess(f.f2), proto.TypePutVersion, f.putReq(ver, nil), proto.CodeConflict)
	}
}

// TestConcurrentEdits (Review Focus 5): two v2 uploads from v1: exactly one
// is accepted, the other gets a retryable conflict.
func TestConcurrentEdits(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x21}
	f.putItem(item, "ops", items.TierStandard)
	reqs := make([][]byte, 2)
	for i, who := range []*identity.Identity{f.f1, f.f2} {
		reqs[i] = f.putReq(f.newVersion(item, "ops", 2, items.TierStandard, []byte{byte(i)}, who), nil)
	}
	var wg sync.WaitGroup
	errs := make([]*proto.Error, 2)
	for i, who := range []*identity.Identity{f.f1, f.f2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i], _ = call(t, f.s, f.sess(who), proto.TypePutVersion, reqs[i])
		}()
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("results: %v / %v", errs[0], errs[1])
	}
	for _, e := range errs {
		if e != nil && (e.Code != proto.CodeConflict || !e.Retryable()) {
			t.Fatalf("loser got %v", e)
		}
	}
}

// TestEditApprovalSingleUse (N11): a use+edit approval lets its grantee
// upload exactly one version.
func TestEditApprovalSingleUse(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x22}
	v1 := f.putItem(item, "ops", items.TierStandard)
	_, g := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)

	// Without the approval the member cannot upload.
	v2 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited"), f.m1)
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, nil), proto.CodeNoGrant)
	// With it: accepted, and the edit is recorded as used.
	f.ok(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g))
	if gr, _ := f.s.st.Grant(g); !gr.EditUsed {
		t.Fatal("edit not marked used")
	}
	// The same grant does not carry a second upload.
	v3 := f.newVersion(item, "ops", 3, items.TierStandard, []byte("again"), f.m1)
	if _, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypePutVersion, f.putReq(v3, &g)); perr == nil {
		t.Fatal("edit approval used twice")
	}
	// A revoked edit grant does not carry an upload either.
	_, g2 := f.approve(v2, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
	f.ok(f.sess(f.f2), proto.TypeRevoke, proto.GrantID{ID: g2}.Marshal())
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v3, &g2), proto.CodeRevoked)
	// A grant id the server does not hold is refused.
	unknown := [16]byte{0x77}
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v3, &unknown), proto.CodeNoGrant)
	// Another member's edit grant does not carry this member's upload.
	_, g3 := f.approve(v2, f.f2, f.m2, 1, items.RightsEdit, time.Hour)
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v3, &g3), proto.CodeNotAdmin)
}

// TestPutVersionEditGrantCorrupt: an edit grant the store cannot read is
// an internal error, not "no such grant".
func TestPutVersionEditGrantCorrupt(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x25}
	v1 := f.putItem(item, "ops", items.TierStandard)
	_, g := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
	var path string
	filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "approval" && filepath.Base(filepath.Dir(p)) == hex.EncodeToString(g[:]) {
			path = p
		}
		return nil
	})
	if path == "" {
		t.Fatal("grant file not found")
	}
	if err := os.WriteFile(path, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	v2 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited"), f.m1)
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g), proto.CodeInternal)
	unknown := [16]byte{0x78}
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &unknown), proto.CodeNoGrant)
}

// TestPutVersionAdminSetChanged (N10): a version built for the old admin
// set gets a distinct retryable error.
func TestPutVersionAdminSetChanged(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.newVersion([16]byte{0x23}, "ops", 1, items.TierStandard, []byte("x"), f.f1)
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	perr := f.refused(f.sess(f.f1), proto.TypePutVersion, f.putReq(ver, nil), proto.CodeAdminSetChanged)
	if !perr.Retryable() {
		t.Fatal("not retryable")
	}
	// Built for the new admin set but the old policy k: rebuilt too.
	ver = f.newVersion([16]byte{0x23}, "ops", 1, items.TierStandard, []byte("x"), f.f1)
	f.setPolicy("ops", items.TierStandard, 2)
	f.refused(f.sess(f.f1), proto.TypePutVersion, f.putReq(ver, nil), proto.CodeAdminSetChanged)
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion([16]byte{0x23}, "ops", 1, items.TierStandard, []byte("x"), f.f1), nil))
}

// setPolicy sets the approval k of (scope, tier), signed by the two team
// admins.
func (f *fx) setPolicy(scope string, tier items.Tier, k uint8) {
	f.t.Helper()
	p := f.st.Policy(scope, uint8(tier))
	body := teamlog.PolicySet{Header: f.header(), Scope: scope, Tier: uint8(tier), K: k, Ceiling: p.Ceiling, ReasonRequired: p.ReasonRequired}
	f.apply(mkEntry(teamlog.KindPolicySet, body.Marshal(), f.f1, f.f2))
}

// getShare is the caller's GetShare of item's current version.
func (f *fx) getShare(id *identity.Identity, item [16]byte) (proto.MyShare, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeGetShare, proto.GetVersion{ItemID: item}.Marshal())
	if perr != nil {
		return proto.MyShare{}, perr
	}
	ms, err := proto.UnmarshalMyShare(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	return ms, nil
}

// TestPutVersionShares: a scope whose policy k is 2 stores a 2-of-3 share
// set with the version, and GetShare returns each admin its own record
// only.
func TestPutVersionShares(t *testing.T) {
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	f.setPolicy("ops", items.TierStandard, 2)
	item := [16]byte{0x41}
	b := f.putItem(item, "ops", items.TierStandard)
	if b.Def.K != 2 || len(b.Def.Holders) != 3 {
		t.Fatalf("def %+v", b.Def)
	}
	stored, err := f.s.st.GetVersion(item, 1)
	if err != nil || !bytes.Equal(stored.Def, b.Def.Marshal()) || len(stored.Shares) != 3 {
		t.Fatalf("stored def/records: %d %v", len(stored.Shares), err)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		ms, perr := f.getShare(id, item)
		if perr != nil {
			t.Fatalf("%x: %v", kid(id), perr)
		}
		if ms.Epoch != 0 || !bytes.Equal(ms.Def, b.Def.Marshal()) {
			t.Fatalf("epoch %d or def differs", ms.Epoch)
		}
		sr, err := wire.UnmarshalSigned(ms.Share)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := items.VerifyShareRecord(testTeam, sr, b.Def, f.f1.Public().Sign, kid(f.f1))
		if err != nil || rec.Holder != kid(id) {
			t.Fatalf("another holder's record served (%v)", err)
		}
		if _, err := items.ShareOf(b.Version, b.Def, rec, id); err != nil {
			t.Fatalf("own share does not open: %v", err)
		}
	}
	// A version that does not carry a record per holder is refused.
	short := f.newVersion([16]byte{0x42}, "ops", 1, items.TierStandard, []byte("x"), f.f1)
	short.Shares = short.Shares[:2]
	f.refused(f.sess(f.f1), proto.TypePutVersion, f.putReq(short, nil), proto.CodeRefused)
}

// TestGetShareNotHolder: a member who is not an admin of the scope, a
// member of another scope, and an unknown item all get CodeNotFound.
func TestGetShareNotHolder(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x43}
	f.putItem(item, "ops", items.TierStandard)
	f.addMember(f.m3, "m3", "eng")
	for _, id := range []*identity.Identity{f.m1, f.m2, f.m3} {
		if _, perr := f.getShare(id, item); perr == nil || perr.Code != proto.CodeNotFound {
			t.Fatalf("%x: %v", kid(id), perr)
		}
	}
	if _, perr := f.getShare(f.f1, [16]byte{0x44}); perr == nil || perr.Code != proto.CodeNotFound {
		t.Fatalf("unknown item: %v", perr)
	}
	if _, perr := f.getShare(f.f1, item); perr != nil {
		t.Fatalf("holder: %v", perr)
	}
}

func TestPutVersionChecksW(t *testing.T) {
	f := newFx(t)
	f.team()
	b := f.newVersion([16]byte{0x24}, "ops", 1, items.TierStandard, []byte("x"), f.f1)
	ver, sv := b.Version, b.Signed
	badW := b
	badW.Version.W = slices.Clone(ver.W)
	badW.Version.W[0] ^= 1
	f.refused(f.sess(f.f1), proto.TypePutVersion, f.putReq(badW, nil), proto.CodeMalformed)
	// Another member cannot upload someone else's signed version.
	f.refused(f.sess(f.f2), proto.TypePutVersion, f.putReq(b, nil), proto.CodeRefused)
	// GetVersion: a scope member reads it, a member of another scope does not.
	f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(b, nil))
	resp := f.ok(f.sess(f.m1), proto.TypeGetVersion, proto.GetVersion{ItemID: ver.ItemID}.Marshal())
	if b, _ := proto.UnmarshalBlob(resp, proto.MaxFrame); !bytes.Equal(b.Data, sv.Marshal()) || bytes.Contains(resp, ver.W) {
		t.Fatal("GetVersion")
	}
	f.addMember(f.m3, "m3", "eng")
	f.refused(f.sess(f.m3), proto.TypeGetVersion, proto.GetVersion{ItemID: ver.ItemID}.Marshal(), proto.CodeNotFound)
}

// TestHeadRepublish (R18): a fresh co-signed head at least every 5 minutes,
// even with no new entries; the published head passes CheckHead.
func TestHeadRepublish(t *testing.T) {
	f := newFx(t)
	f.team()
	if !f.cosign(f.wit) {
		t.Fatal("quorum 1 head not published")
	}
	r := f.sync(f.m1, 0, 0)
	if r.Head == nil || r.Head.Head.Size != f.st.Seq {
		t.Fatalf("published head: %+v", r.Head)
	}
	if err := teamlog.CheckHead(nil, f.st, *r.Head, f.clk.Now()); err != nil {
		t.Fatalf("published head does not check: %v", err)
	}
	t0 := r.Head.Head.Time

	f.s.tick(f.clk.Add(time.Minute))
	if hs, _ := proto.UnmarshalHeads(f.ok(newSession(f.wit.pub), proto.TypeGetHead, nil)); hs.Candidate != nil {
		t.Fatal("candidate one minute after a publish, with no new entries")
	}
	f.s.tick(f.clk.Add(4 * time.Minute))
	if !f.cosign(f.wit) {
		t.Fatal("republished head not published")
	}
	r = f.sync(f.m1, 0, 0)
	if r.Head.Head.Time <= t0 || r.Head.Head.Size != f.st.Seq {
		t.Fatalf("head not refreshed: %d -> %d", t0, r.Head.Head.Time)
	}
	if err := teamlog.CheckHead(nil, f.st, *r.Head, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	// A co-signature for a stale candidate is refused (retryable).
	old := wire.Sign(f.wit.priv, teamlog.HeadDomain, r.Head.Head.Marshal())
	f.refused(newSession(f.wit.pub), proto.TypeCoSign, proto.Blob{Data: old.Marshal()}.Marshal(), proto.CodeStale)
	// A non-witness signature is refused.
	f.s.tick(f.clk.Add(5 * time.Minute))
	f.closed(f.sess(f.m1), proto.TypeCoSign, proto.Blob{Data: old.Marshal()}.Marshal())
	// The published head survives a restart.
	f.reopen()
	if r2 := f.sync(f.m1, 0, 0); r2.Head == nil || r2.Head.Head.Time != r.Head.Head.Time {
		t.Fatal("head lost on restart")
	}
}

// TestHandoverHeads (R17, N7, R20): a witness change needs a head
// co-signed by the old and the new set; a second change waits for it; the
// old witnesses stay admitted until then; the handover head is kept.
func TestHandoverHeads(t *testing.T) {
	f := newFx(t)
	f.team()
	// No witness change before the first head.
	w2 := newEd(t)
	ws := func(quorum uint8, wits ...ed25519.PublicKey) teamlog.Entry {
		return mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: f.header(), Witnesses: wits, Quorum: quorum}.Marshal(), f.f1, f.f2)
	}
	f.refused(f.sess(f.f1), proto.TypeAppendLog, ws(1, w2.pub).Marshal(), proto.CodeHeadPending)
	if !f.cosign(f.wit) {
		t.Fatal("first head")
	}
	prev := f.st

	// Replace wit by w2.
	f.apply(ws(1, w2.pub))
	// A second change waits for the handover head.
	w3 := newEd(t)
	perr := f.refused(f.sess(f.f1), proto.TypeAppendLog, ws(1, w3.pub).Marshal(), proto.CodeHeadPending)
	if !perr.Retryable() {
		t.Fatal("head pending not retryable")
	}
	// The old witness is still admitted (its co-signature is needed).
	if err := f.s.PeerCheck(f.wit.pub); err != nil {
		t.Fatalf("old witness refused before the handover head: %v", err)
	}
	if f.cosign(w2) {
		t.Fatal("handover head published with only the new set's quorum")
	}
	if !f.cosign(f.wit) {
		t.Fatal("handover head not published with both quorums")
	}
	if err := f.s.PeerCheck(f.wit.pub); err == nil {
		t.Fatal("old witness still admitted after the handover")
	}
	r := f.sync(f.m1, prev.Seq, 0)
	if len(r.Handovers) != 1 {
		t.Fatalf("%d handover heads", len(r.Handovers))
	}
	if err := teamlog.CheckHandoverHead(prev, f.st, r.Handovers[0], f.clk.Now()); err != nil {
		t.Fatalf("handover head does not check: %v", err)
	}
	if r2 := f.sync(f.m1, r.Handovers[0].Head.Size, 0); len(r2.Handovers) != 0 {
		t.Fatal("handover heads not filtered by size")
	}

	// Now the next change is allowed, and the first handover head is kept.
	f.apply(ws(1, w3.pub))
	f.s.tick(f.clk.Add(time.Minute))
	f.cosign(w2)
	if !f.cosign(w3) {
		t.Fatal("second handover")
	}
	f.reopen()
	if r := f.sync(f.m1, 0, 0); len(r.Handovers) != 2 {
		t.Fatalf("after restart: %d handover heads", len(r.Handovers))
	}
}

// TestHostileFrames: unknown types and oversized bodies close the session
// without a response; malformed bodies are refused.
func TestHostileFrames(t *testing.T) {
	f := newFx(t)
	f.team()
	f.closed(f.sess(f.m1), 0, nil)
	f.closed(f.sess(f.m1), 999, nil)
	f.closed(f.sess(f.m1), proto.TypeSync, make([]byte, 17))
	f.closed(f.sess(f.m1), proto.TypeGetHead, []byte{0})
	f.closed(f.sess(f.m1), proto.TypePostRequest, make([]byte, 4+proto.MaxBodyPostRequest+items.MaxEnvelopesSize+1))
	f.refused(f.sess(f.m1), proto.TypeSync, make([]byte, 3), proto.CodeMalformed)
	f.refused(f.sess(f.m1), proto.TypeGetLog, proto.GetLog{From: 0, To: 1 << 40}.Marshal(), proto.CodeNotFound)
	f.refused(f.sess(f.m1), proto.TypeGetProofs, proto.GetProofs{Size: 1 << 40}.Marshal(), proto.CodeNotFound)
	f.refused(f.sess(f.m1), proto.TypePutVersion, []byte{0, 0, 0, 1}, proto.CodeMalformed)
	f.refused(f.sess(f.m1), proto.TypePutVersion, proto.PutVersion{Version: []byte{1}, W: make([]byte, proto.MaxW+1)}.Marshal(), proto.CodeMalformed)

	// R26: a version over the frame-safe limit is "item too large".
	big := proto.PutVersion{Version: make([]byte, items.MaxSignedVersion+1), W: []byte{1}}.Marshal()
	if perr := f.refused(f.sess(f.m1), proto.TypePutVersion, big, proto.CodeMalformed); !strings.Contains(perr.Msg, "too large") {
		t.Fatalf("oversized version: %q", perr.Msg)
	}

	// GetLog and GetProofs serve what a client needs to verify.
	resp := f.ok(f.sess(f.m1), proto.TypeGetLog, proto.GetLog{From: 0, To: f.st.Seq}.Marshal())
	le, err := proto.UnmarshalLogEntries(resp)
	if err != nil || uint64(len(le.Entries)) != f.st.Seq {
		t.Fatalf("GetLog: %v %d", err, len(le.Entries))
	}
	f.cosign(f.wit)
	head := f.sync(f.m1, 0, 0).Head
	resp = f.ok(f.sess(f.m1), proto.TypeGetProofs, proto.GetProofs{Size: head.Head.Size, OldSize: 2, Indices: []uint64{0, 3}}.Marshal())
	pr, err := proto.UnmarshalProofs(resp)
	if err != nil || len(pr.Inclusion) != 2 {
		t.Fatal(err)
	}
	if err := merkle.VerifyInclusion(3, head.Head.Size, merkle.LeafHash(le.Entries[3]), pr.Inclusion[1], head.Head.Root); err != nil {
		t.Fatal(err)
	}
}

func TestPostRequestDelivered(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x25}
	f.putItem(item, "ops", items.TierStandard)
	r := items.Request{RequestID: [16]byte{1}, ItemID: item, Want: time.Hour}
	envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	req, err := items.NewRequest(f.m1, r)
	if err != nil {
		t.Fatal(err)
	}
	post := proto.Reasoned{Signed: req.Marshal(), Envelopes: envs}.Marshal()
	f.ok(f.sess(f.m1), proto.TypePostRequest, post)
	for _, adm := range []*identity.Identity{f.f1, f.f2} {
		got := false
		for _, m := range f.sync(adm, 0, 0).Mail {
			got = got || (m.Kind == proto.MailRequest && bytes.Equal(m.Body,
				proto.Reasoned{Signed: req.Marshal(), Envelopes: items.EnvelopeFor(envs, kid(adm))}.Marshal()))
		}
		if !got {
			t.Fatal("admin did not get the request with its own envelope")
		}
	}
	// Someone else's request cannot be posted by another member.
	f.refused(f.sess(f.m2), proto.TypePostRequest, post, proto.CodeRefused)
	// An audit event must be signed by the session's member.
	ev := wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("grant used"))
	f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: ev.Marshal()}.Marshal())
	f.refused(f.sess(f.m2), proto.TypePostAudit, proto.Blob{Data: ev.Marshal()}.Marshal(), proto.CodeRefused)
	// KnockKey: the current key, sealed to the caller.
	resp := f.ok(f.sess(f.m1), proto.TypeKnockKey, nil)
	sl, _ := proto.UnmarshalSealed(resp)
	k, err := f.m1.Open(proto.InfoKnock, sl.Sealed)
	if err != nil || !bytes.Equal(k, f.s.KnockKeys()[0]) {
		t.Fatal("KnockKey")
	}
}

// grantRecord is the store record of a signed approval (to put one in the
// store directly, bypassing PostApproval's checks).
func grantRecord(t testing.TB, s wire.Signed) store.Grant {
	t.Helper()
	app, err := items.UnmarshalApproval(s.Body)
	if err != nil {
		t.Fatal(err)
	}
	return store.Grant{ID: app.GrantID, ItemID: app.ItemID, Grantee: app.Grantee, Approval: s.Marshal()}
}

// TestStrangerSessionsCapped: keys that are neither members nor witnesses
// (admitted while an invite is open) share a small session cap; at the cap
// the oldest stranger session is closed to make room, and a member still
// connects.
func TestStrangerSessionsCapped(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.maxStrangers = 2
	f.ok(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, [32]byte{7}, f.clk.Now().Add(time.Hour).Unix(), ""))
	n := f.serve()
	k := f.s.KnockKeys()[0]
	waitStrangers := func(want int) {
		deadline := time.Now().Add(5 * time.Second)
		for {
			f.s.sessMu.Lock()
			got := f.s.strangers
			f.s.sessMu.Unlock()
			if got == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d stranger sessions, want %d", got, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	var held []*transport.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for i := 0; i < 3; i++ {
		c, err := f.dial(n, newEd(t).priv, k)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		waitStrangers(min(i+1, 2))
	}
	// Wait for the server to register the third (evicting the first).
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		f.s.sessMu.Lock()
		ev := f.s.evictions
		f.s.sessMu.Unlock()
		if ev == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no eviction at the stranger cap")
		}
	}
	// The oldest was closed; the newest is live.
	if _, _, err := rt(t, held[0], proto.TypeJoinRequest, proto.JoinRequest{Name: "x"}.Marshal()); err == nil {
		t.Fatal("the oldest stranger session survived the cap")
	}
	if _, perr, err := rt(t, held[2], proto.TypeJoinRequest, proto.JoinRequest{Token: [32]byte{1}, Public: []byte{1}, Name: "x"}.Marshal()); err != nil || perr == nil {
		t.Fatalf("newest stranger session: %v %v", err, perr)
	}
	c, err := f.dial(n, f.m1.Sign, k)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, perr, err := rt(t, c, proto.TypeSync, proto.Sync{}.Marshal()); err != nil || perr != nil {
		t.Fatalf("member locked out: %v %v", err, perr)
	}
}

// TestStrangerLifetime: a stranger (here a bootstrap) session has one
// absolute deadline from accept, not one per frame.
func TestStrangerLifetime(t *testing.T) {
	f := newFx(t)
	f.s.strangerLifetime = 600 * time.Millisecond
	n := f.serve()
	c, err := f.dial(n, f.f1.Sign, f.bootK)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(350 * time.Millisecond)
	if _, perr, err := rt(t, c, proto.TypeBootstrap, proto.Bootstrap{Token: f.token}.Marshal()); err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	time.Sleep(350 * time.Millisecond) // within a per-frame deadline, past the lifetime
	if _, _, err := rt(t, c, proto.TypeAppendLog, f.genesis().Marshal()); err == nil {
		t.Fatal("stranger session outlived its lifetime")
	}
}

// TestJoinKeepsInviteIfUndelivered: a join request no team admin received
// does not use up the invite (retryable), and a stranger session carries
// one JoinRequest only.
func TestJoinKeepsInviteIfUndelivered(t *testing.T) {
	f := newFx(t)
	f.team()
	var token [32]byte
	rand.Read(token[:])
	f.ok(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, sha256.Sum256(token[:]), f.clk.Now().Add(time.Hour).Unix(), ""))
	join := joinReq(f.m3, token, "dana")
	deliverFail = func([32]byte) bool { return true }
	_, perr, keep := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest, join)
	deliverFail = nil
	if perr == nil || perr.Code != proto.CodeUnavailable || !perr.Retryable() || keep {
		t.Fatalf("undelivered join: %v keep %v", perr, keep)
	}
	if err := f.s.st.InviteValid(sha256.Sum256(token[:]), f.clk.Now()); err != nil {
		t.Fatalf("invite used up by an undelivered join: %v", err)
	}
	ss := f.sess(f.m3)
	if _, perr, _ := call(t, f.s, ss, proto.TypeJoinRequest, join); perr != nil {
		t.Fatal(perr)
	}
	f.closed(ss, proto.TypeJoinRequest, join)
}

// TestKnockSealsOutsideTheLock (R28): the per-member seals of a knock
// rotation run without the server mutex.
func TestKnockSealsOutsideTheLock(t *testing.T) {
	f := newFx(t)
	f.team()
	seals, free := 0, 0
	sealHook = func() {
		seals++
		if f.s.mu.TryLock() {
			free++
			f.s.mu.Unlock()
		}
	}
	defer func() { sealHook = nil }()
	f.s.tick(f.clk.Add(31 * 24 * time.Hour))
	if seals != 4 || free != seals {
		t.Fatalf("%d seals, %d with the mutex free", seals, free)
	}
	for _, id := range []*identity.Identity{f.f1, f.m1} {
		got := f.knockKeysIn(id)
		if len(got) == 0 || !bytes.Equal(got[len(got)-1], f.s.KnockKeys()[0]) {
			t.Fatal("rotated key not delivered")
		}
	}
}

// TestInviteLifeBounded: an invite lives at most MaxInviteLife (7 days).
func TestInviteLifeBounded(t *testing.T) {
	f := newFx(t)
	f.team()
	inv := f.inviteReq(f.f1, [32]byte{8}, f.clk.Now().Add(MaxInviteLife+time.Hour).Unix(), "")
	f.refused(f.sess(f.f1), proto.TypeInvite, inv, proto.CodeRefused)
	inv = f.inviteReq(f.f1, [32]byte{8}, f.clk.Now().Add(MaxInviteLife-time.Hour).Unix(), "")
	f.ok(f.sess(f.f1), proto.TypeInvite, inv)
}

// TestMailboxBounded (R27): revoking twice delivers one notice; a full
// mailbox refuses members' requests, but knock keys, revocation notices
// and join requests evict the oldest non-critical items; MailAck frees
// room.
func TestMailboxBounded(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x26}, "ops", items.TierStandard)
	_, g := f.approve(ver, f.f2, f.m1, 1, items.RightsUse, time.Hour)
	before := f.s.st.MailNext(kid(f.m1))
	for i := 0; i < 3; i++ {
		f.ok(f.sess(f.f1), proto.TypeRevoke, proto.GrantID{ID: g}.Marshal())
	}
	if got := f.s.st.MailNext(kid(f.m1)) - before; got != 1 {
		t.Fatalf("%d revocation notices for one grant", got)
	}

	// Fill both admins' mailboxes with requests.
	f.s.maxMailbox = max(f.s.st.MailCount(kid(f.f1)), f.s.st.MailCount(kid(f.f2))) + 2
	post := func(i byte) *proto.Error {
		req, err := items.NewRequest(f.m1, items.Request{RequestID: [16]byte{i}, ItemID: ver.Version.ItemID, Want: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		_, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: req.Marshal()}.Marshal())
		return perr
	}
	var last *proto.Error
	for i := byte(0); i < 10 && last == nil; i++ {
		last = post(i)
	}
	if last == nil || last.Code != proto.CodeFull {
		t.Fatalf("full mailboxes: %v", last)
	}
	full := f.s.st.MailCount(kid(f.f1))
	if full > f.s.maxMailbox {
		t.Fatalf("mailbox holds %d > cap %d", full, f.s.maxMailbox)
	}
	// A knock key rotation still reaches the full mailbox, evicting a request.
	f.removeMember(f.m2, "ops")
	nextBefore := f.s.st.MailNext(kid(f.f1))
	f.s.tick(f.clk.Add(time.Hour))
	if f.s.st.MailNext(kid(f.f1)) != nextBefore+1 || f.s.st.MailCount(kid(f.f1)) != full {
		t.Fatal("knock key not delivered to a full mailbox by eviction")
	}
	if got := f.knockKeysIn(f.f1); len(got) == 0 || !bytes.Equal(got[len(got)-1], f.s.KnockKeys()[0]) {
		t.Fatal("new knock key not in the full mailbox")
	}
	// A join request (critical) also gets in.
	var token [32]byte
	rand.Read(token[:])
	f.ok(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, sha256.Sum256(token[:]), f.clk.Now().Add(time.Hour).Unix(), ""))
	if _, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest,
		joinReq(f.m3, token, "dana")); perr != nil {
		t.Fatalf("join into full mailboxes: %v", perr)
	}

	// MailAck frees room: the member's own items only, up to a cursor.
	next := f.s.st.MailNext(kid(f.f1))
	f.ok(f.sess(f.f1), proto.TypeMailAck, proto.MailAck{UpTo: next}.Marshal())
	if n := f.s.st.MailCount(kid(f.f1)); n != 0 {
		t.Fatalf("after ack: %d items", n)
	}
	if f.s.st.MailCount(kid(f.f2)) == 0 {
		t.Fatal("ack touched another member's mailbox")
	}
	f.refused(f.sess(f.f1), proto.TypeMailAck, proto.MailAck{UpTo: next + 9}.Marshal(), proto.CodeRefused)
	if perr := post(99); perr != nil {
		t.Fatalf("request after ack: %v", perr)
	}
	// Strangers and witnesses cannot ack.
	f.closed(f.sess(f.m3), proto.TypeMailAck, proto.MailAck{}.Marshal())
}

// TestWitnessOps: a witness may fetch the current knock key (in the clear
// inside TLS: it has no encryption key) and send a signed alarm, which
// reaches every team admin as critical mail, at most MaxHeldAlarms per
// witness and admin. Members may not send alarms; an alarm must be signed
// by the sending witness under proto.DomainAlarm.
func TestWitnessOps(t *testing.T) {
	f := newFx(t)
	f.team()
	ws := newSession(f.wit.pub)
	k, err := proto.UnmarshalWitnessKnock(f.ok(ws, proto.TypeKnockKey, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cur := f.s.KnockKeys()[0]; !bytes.Equal(k.Key, cur) {
		t.Fatal("witness knock key is not the current one")
	}
	if _, err := proto.UnmarshalSealed(f.ok(f.sess(f.m1), proto.TypeKnockKey, nil)); err != nil {
		t.Fatalf("member knock key not sealed: %v", err)
	}

	alarm := func(key ed25519.PrivateKey, domain string, team [16]byte) []byte {
		a := proto.Alarm{TeamID: team, Size: 3, Time: f.clk.Now().Unix(), Reason: "fork"}
		return proto.Blob{Data: wire.Sign(key, domain, a.Marshal()).Marshal()}.Marshal()
	}
	f.closed(f.sess(f.m1), proto.TypeAlarm, alarm(f.m1.Sign, proto.DomainAlarm, testTeam))
	f.refused(ws, proto.TypeAlarm, alarm(f.wit.priv, teamlog.HeadDomain, testTeam), proto.CodeRefused)
	f.refused(ws, proto.TypeAlarm, alarm(newEd(t).priv, proto.DomainAlarm, testTeam), proto.CodeRefused)
	f.refused(ws, proto.TypeAlarm, alarm(f.wit.priv, proto.DomainAlarm, [16]byte{1}), proto.CodeRefused)
	for range MaxHeldAlarms {
		f.ok(ws, proto.TypeAlarm, alarm(f.wit.priv, proto.DomainAlarm, testTeam))
	}
	f.refused(ws, proto.TypeAlarm, alarm(f.wit.priv, proto.DomainAlarm, testTeam), proto.CodeFull)
	for _, admin := range []*identity.Identity{f.f1, f.f2} {
		n := 0
		for _, m := range f.sync(admin, 0, 0).Mail {
			if m.Kind == proto.MailAlarm {
				n++
			}
		}
		if n != MaxHeldAlarms {
			t.Fatalf("%d alarms in a team admin's mailbox", n)
		}
	}
	for _, m := range f.sync(f.m1, 0, 0).Mail {
		if m.Kind == proto.MailAlarm {
			t.Fatal("alarm delivered to a non-admin member")
		}
	}
}

// TestInviteApprovalAndKnock (spec §9.2, N13): an invite is registered
// only under an approval signed by the session's admin for this team; a
// scope admin may invite to its own scope only; the join mail carries the
// approval to the team admins and the scope's admins; the invite's own
// knock key opens the port while the invite is open and for
// InviteKnockAfterUse once used, then leaves the listener; an unused
// invite past its time is refused as expired.
func TestInviteApprovalAndKnock(t *testing.T) {
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	now := f.clk.Now()
	exp := now.Add(time.Hour).Unix()
	other := proto.InviteApproval{TeamID: [16]byte{9}, TokenHash: [32]byte{1}, NotAfter: exp}.Marshal()
	k := make([]byte, proto.InviteKnockSize)
	f.refused(f.sess(f.f1), proto.TypeInvite, proto.Invite{Approval: wire.Sign(f.f1.Sign, proto.DomainInvite, other).Marshal(), Knock: k}.Marshal(), proto.CodeRefused)
	wrongDomain := proto.InviteApproval{TeamID: testTeam, TokenHash: [32]byte{1}, NotAfter: exp}.Marshal()
	f.refused(f.sess(f.f1), proto.TypeInvite, proto.Invite{Approval: wire.Sign(f.f1.Sign, proto.DomainAudit, wrongDomain).Marshal(), Knock: k}.Marshal(), proto.CodeRefused)
	f.refused(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, [32]byte{1}, exp, "eng"), proto.CodeNotAdmin)
	f.refused(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, [32]byte{1}, exp, ""), proto.CodeNotAdmin)
	f.refused(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, [32]byte{1}, exp, "nosuch"), proto.CodeRefused)
	f.refused(f.sess(f.m2), proto.TypeInvite, f.inviteReq(f.m2, [32]byte{1}, exp, "ops"), proto.CodeNotAdmin) // a plain member

	var token [32]byte
	rand.Read(token[:])
	body := f.inviteReq(f.m1, sha256.Sum256(token[:]), exp, "ops")
	inv, _ := proto.UnmarshalInvite(body)
	f.ok(f.sess(f.m1), proto.TypeInvite, body)
	// A request whose claim names another invite is refused (the token
	// stays unused).
	var other2 [32]byte
	other2[0] = 0x77
	bad := proto.JoinClaim{TeamID: testTeam, TokenHash: sha256.Sum256(other2[:]), Public: f.m3.Public().Marshal(), Name: "dana"}.Marshal()
	badReq := proto.JoinRequest{Token: token, Public: f.m3.Public().Marshal(), Name: "dana", Sig: wire.Sign(f.m3.Sign, proto.DomainJoin, bad).Sig}.Marshal()
	if _, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest, badReq); perr == nil || perr.Code != proto.CodeRefused {
		t.Fatalf("claim for another invite: %v", perr)
	}
	has := func(keys [][]byte) bool {
		for _, x := range keys {
			if bytes.Equal(x, inv.Knock) {
				return true
			}
		}
		return false
	}
	if !has(f.s.KnockKeys()) || has(f.s.TeamKnockKeys()) {
		t.Fatal("the invite's knock key is not (only) on the listener")
	}
	if _, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest,
		joinReq(f.m3, token, "dana")); perr != nil {
		t.Fatal(perr)
	}
	for _, adm := range []*identity.Identity{f.f1, f.f2, f.m1} {
		var got []byte
		for _, m := range f.sync(adm, 0, 0).Mail {
			if j, err := proto.UnmarshalJoin(m.Body); m.Kind == proto.MailJoin && err == nil {
				got = j.Invite
			}
		}
		sa, err := wire.UnmarshalSigned(got)
		if err != nil || sa.Signer != kid(f.m1) || sa.Verify(f.m1.Public().Sign) != nil {
			t.Fatalf("admin %s: join mail without the signed approval (%v)", adm.Public().Sign, err)
		}
	}
	// Used, not admitted: the key stays (the newcomer's join-wait knocks
	// with it) for at most InviteKeyLife.BeforeAdmit, then goes.
	f.s.tick(f.clk.Add(2 * time.Hour))
	if !has(f.s.KnockKeys()) {
		t.Fatal("a used invite's knock key left before the admission")
	}
	f.s.tick(f.clk.Add(InviteKeyLife.BeforeAdmit))
	if has(f.s.KnockKeys()) {
		t.Fatal("a used invite's knock key outlived InviteKeyLife.BeforeAdmit with no admission")
	}
	if _, err := f.s.st.Invite(sha256.Sum256(token[:])); err == nil {
		t.Fatal("a used invite never admitted was not pruned")
	}
	// Unused past its time: refused as expired, and its key gone.
	rand.Read(token[:])
	body = f.inviteReq(f.f1, sha256.Sum256(token[:]), f.clk.Now().Add(MaxInviteLife-time.Minute).Unix(), "")
	inv, _ = proto.UnmarshalInvite(body)
	f.ok(f.sess(f.f1), proto.TypeInvite, body)
	f.clk.Add(MaxInviteLife)
	if _, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest,
		joinReq(f.m3, token, "dana")); perr == nil || perr.Code != proto.CodeExpired {
		t.Fatalf("expired invite: %v", perr)
	}
	f.s.tick(f.clk.Now())
	if has(f.s.KnockKeys()) {
		t.Fatal("an expired invite's knock key is still on the listener")
	}
}

// m4 is a fifth identity, made on first use.
func (f *fx) m4() *identity.Identity {
	if f.m4id == nil {
		f.m4id = ids(f.t, 6)[5]
	}
	return f.m4id
}

// inviteUsed registers an invite by f1 for scope directly in the store
// and uses it for id (no caps, no mail, no knock-key publication).
func (f *fx) inviteUsed(id *identity.Identity, scope string) [32]byte {
	f.t.Helper()
	var h [32]byte
	rand.Read(h[:])
	inv, _ := proto.UnmarshalInvite(f.inviteReq(f.f1, h, f.clk.Now().Add(time.Hour).Unix(), scope))
	if err := f.s.st.PutInvite(h, f.clk.Now().Add(time.Hour).Unix(), kid(f.f1), inv.Approval, inv.Knock, knock.KeyID(inv.Knock)); err != nil {
		f.t.Fatal(err)
	}
	if err := f.s.st.UseInvite(h, f.clk.Now(), kid(id)); err != nil {
		f.t.Fatal(err)
	}
	return h
}

// invited registers an invite by admin for scope and has id send its join
// request; it returns the invite's knock key and token hash.
func (f *fx) invited(admin, id *identity.Identity, scope string) ([]byte, [32]byte) {
	f.t.Helper()
	var token [32]byte
	rand.Read(token[:])
	h := sha256.Sum256(token[:])
	body := f.inviteReq(admin, h, f.clk.Now().Add(time.Hour).Unix(), scope)
	inv, _ := proto.UnmarshalInvite(body)
	f.ok(f.sess(admin), proto.TypeInvite, body)
	if _, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeJoinRequest, joinReq(id, token, "dana")); perr != nil {
		f.t.Fatal(perr)
	}
	return inv.Knock, h
}

func listed(keys [][]byte, k []byte) bool {
	for _, x := range keys {
		if bytes.Equal(x, k) {
			return true
		}
	}
	return false
}

// TestInviteKeyAdmission (R36, fix round 1 I-1): a used invite's knock key
// is anchored to the admission, not the join request. A second admin
// signing more than 8 days after the request (inside the proposal's life)
// still admits a newcomer who can reach the server; the key goes once the
// member comes with another knock key (it has the team's), or AfterAdmit
// after the admission if it never does.
func TestInviteKeyAdmission(t *testing.T) {
	f := newFx(t)
	f.team()
	k, _ := f.invited(f.f1, f.m3, "ops")
	// Day 6: an admin proposes; day 12 the second co-signs (the log did
	// not move in between: the proposal is still good).
	f.s.tick(f.clk.Add(6 * 24 * time.Hour))
	h := f.header()
	h.Proposer = kid(f.f1)
	add := teamlog.MemberAdd{Header: h, Member: f.m3.Public(), Name: "dana", Scope: "ops"}.Marshal()
	f.ok(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: mkEntry(teamlog.KindMemberAdd, add, f.f1).Marshal()}.Marshal())
	f.s.tick(f.clk.Add(6 * 24 * time.Hour))
	if !listed(f.s.KnockKeys(), k) {
		t.Fatal("the newcomer's key left before the admission (day 12)")
	}
	f.apply(mkEntry(teamlog.KindMemberAdd, add, f.f1, f.f2))
	f.s.tick(f.clk.Add(3 * 24 * time.Hour)) // day 15: past 2×PendingLife from the request
	if !listed(f.s.KnockKeys(), k) {
		t.Fatal("an admitted member's invite key left before it took the team's key")
	}
	// A session knocked with the invite key does not retire it.
	ss := f.sess(f.m3)
	ss.knockID = knock.KeyID(k)
	f.sync(f.m3, 0, 0)
	call(t, f.s, ss, proto.TypeKnockKey, nil)
	if !listed(f.s.KnockKeys(), k) {
		t.Fatal("retired while the member still knocks with the invite key")
	}
	// A session knocked with the team key retires it.
	ss = f.sess(f.m3)
	ss.knockID = knock.KeyID(f.s.TeamKnockKeys()[0])
	call(t, f.s, ss, proto.TypeGetHead, nil)
	if listed(f.s.KnockKeys(), k) {
		t.Fatal("the invite key outlived the member's first team-key session")
	}

	// A member admitted who never comes: AfterAdmit after the admission.
	k2, _ := f.invited(f.f1, f.m4(), "ops")
	f.addMember(f.m4(), "erin", "ops")
	f.s.tick(f.clk.Add(InviteKeyLife.AfterAdmit - time.Hour))
	if !listed(f.s.KnockKeys(), k2) {
		t.Fatal("left before AfterAdmit")
	}
	f.s.tick(f.clk.Add(time.Hour))
	if listed(f.s.KnockKeys(), k2) {
		t.Fatal("outlived AfterAdmit")
	}
}

// TestInviteProposeLate: an admission is proposed within PendingLife of the
// join request (so it completes while the newcomer's key is live).
func TestInviteProposeLate(t *testing.T) {
	f := newFx(t)
	f.team()
	f.invited(f.f1, f.m3, "ops")
	f.s.tick(f.clk.Add(PendingLife))
	h := f.header()
	h.Proposer = kid(f.f1)
	add := teamlog.MemberAdd{Header: h, Member: f.m3.Public(), Name: "dana", Scope: "ops"}.Marshal()
	f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: mkEntry(teamlog.KindMemberAdd, add, f.f1).Marshal()}.Marshal(), proto.CodeExpired)
}

// TestInviteKeyAdmittedAcrossRestart: an invite's admission (and its live
// key) survives a restart.
func TestInviteKeyAdmittedAcrossRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	k, h := f.invited(f.f1, f.m3, "ops")
	f.addMember(f.m3, "dana", "ops")
	f.reopen()
	rec, err := f.s.st.Invite(h)
	if err != nil || rec.AdmittedAt == 0 {
		t.Fatalf("admission after reload: %+v %v", rec, err)
	}
	if !listed(f.s.KnockKeys(), k) {
		t.Fatal("key lost on restart")
	}
}

// TestInviteCancel (R37): the inviting admin, a team admin or an admin of
// the invite's scope deletes an invite, with its knock key: a join is then
// refused. A plain member cannot; an admitted newcomer's invite is not
// cancelled (remove the member instead).
func TestInviteCancel(t *testing.T) {
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	cancel := func(by *identity.Identity, h [32]byte) []byte {
		return wire.Sign(by.Sign, proto.DomainInviteCancel, proto.InviteCancel{TeamID: testTeam, TokenHash: h}.Marshal()).Marshal()
	}
	var token [32]byte
	rand.Read(token[:])
	h := sha256.Sum256(token[:])
	body := f.inviteReq(f.f1, h, f.clk.Now().Add(time.Hour).Unix(), "ops")
	inv, _ := proto.UnmarshalInvite(body)
	f.ok(f.sess(f.f1), proto.TypeInvite, body)
	f.refused(f.sess(f.m2), proto.TypeInviteCancel, cancel(f.m2, h), proto.CodeNotAdmin) // a plain member
	f.refused(f.sess(f.m1), proto.TypeInviteCancel, cancel(f.f1, h), proto.CodeRefused)  // signed by another key
	wrong := wire.Sign(f.m1.Sign, proto.DomainInvite, proto.InviteCancel{TeamID: testTeam, TokenHash: h}.Marshal()).Marshal()
	f.refused(f.sess(f.m1), proto.TypeInviteCancel, wrong, proto.CodeRefused) // N1: another domain
	f.ok(f.sess(f.m1), proto.TypeInviteCancel, cancel(f.m1, h))               // the scope's admin
	if listed(f.s.KnockKeys(), inv.Knock) {
		t.Fatal("cancelled invite's key still on the listener")
	}
	if _, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypeJoinRequest, joinReq(f.m3, token, "dana")); perr == nil || perr.Code != proto.CodeNotFound {
		t.Fatalf("join after cancel: %v", perr)
	}
	f.refused(f.sess(f.f1), proto.TypeInviteCancel, cancel(f.f1, h), proto.CodeNotFound)

	// Used, not admitted: cancelling retires the newcomer's key.
	k, h2 := f.invited(f.f1, f.m3, "ops")
	f.ok(f.sess(f.f2), proto.TypeInviteCancel, cancel(f.f2, h2)) // a team admin
	if listed(f.s.KnockKeys(), k) {
		t.Fatal("cancelled used invite's key still on the listener")
	}
	// Admitted: refused.
	_, h3 := f.invited(f.f1, f.m4(), "ops")
	f.addMember(f.m4(), "erin", "ops")
	f.refused(f.sess(f.f1), proto.TypeInviteCancel, cancel(f.f1, h3), proto.CodeRefused)
}

// TestInvitesPerInviter (m-7): one admin holds at most MaxInvitesPerInviter
// invites with a live knock key, used ones included, so a scope admin
// cannot use up the team's MaxInviteKnocks (by cycling invites through its
// own joins either).
func TestInvitesPerInviter(t *testing.T) {
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	exp := f.clk.Now().Add(time.Hour).Unix()
	// Two of its invites used (keys live, waiting for an admission).
	f.invited(f.m1, f.m3, "ops")
	f.invited(f.m1, f.m4(), "ops")
	for i := 2; i < MaxInvitesPerInviter; i++ {
		f.ok(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, [32]byte{byte(i + 1)}, exp, "ops"))
	}
	f.refused(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, [32]byte{0x40}, exp, "ops"), proto.CodeFull)
	f.ok(f.sess(f.f1), proto.TypeInvite, f.inviteReq(f.f1, [32]byte{0x41}, exp, ""))
	// Once the used ones' keys lapse (no admission), it may invite again.
	f.s.tick(f.clk.Add(InviteKeyLife.BeforeAdmit))
	f.ok(f.sess(f.m1), proto.TypeInvite, f.inviteReq(f.m1, [32]byte{0x42}, f.clk.Now().Add(time.Hour).Unix(), "ops"))
}

// TestInviteCancelStopsAdmission (final review I-2, ruling R43): cancelling
// a used invite before the admission stops it: the pending admission is
// dropped, a co-signature finds nothing, a new proposal and a fully
// signed AppendLog of it are refused. A new key needs a live, used,
// uncancelled invite; an existing member joins another scope without one.
func TestInviteCancelStopsAdmission(t *testing.T) {
	f := newFx(t)
	f.team()
	cancel := func(by *identity.Identity, h [32]byte) []byte {
		return wire.Sign(by.Sign, proto.DomainInviteCancel, proto.InviteCancel{TeamID: testTeam, TokenHash: h}.Marshal()).Marshal()
	}
	_, h := f.invited(f.f1, f.m3, "ops")
	hd := f.header()
	hd.Proposer = kid(f.f1)
	add := teamlog.MemberAdd{Header: hd, Member: f.m3.Public(), Name: "dana", Scope: "ops"}.Marshal()
	resp := f.ok(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: mkEntry(teamlog.KindMemberAdd, add, f.f1).Marshal()}.Marshal())
	ph, _ := proto.UnmarshalHash(resp)
	f.ok(f.sess(f.f2), proto.TypeInviteCancel, cancel(f.f2, h))
	pl, _ := proto.UnmarshalPendingList(f.ok(f.sess(f.f2), proto.TypePending, nil))
	if len(pl.Entries) != 0 {
		t.Fatalf("%d pending entries after the cancel", len(pl.Entries))
	}
	full := mkEntry(teamlog.KindMemberAdd, add, f.f1, f.f2)
	var sig []byte
	for _, s := range full.Sigs {
		if s.Signer == kid(f.f2) {
			sig = s.Sig
		}
	}
	f.refused(f.sess(f.f2), proto.TypeCoSignEntry, proto.CoSignEntry{ID: ph.H, Sig: sig}.Marshal(), proto.CodeNotFound)
	f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: mkEntry(teamlog.KindMemberAdd, add, f.f1).Marshal()}.Marshal(), proto.CodeRefused)
	f.refused(f.sess(f.f1), proto.TypeAppendLog, proto.AppendLog{Entry: full.Marshal()}.Marshal(), proto.CodeRefused)
	if f.s.cur.Members[kid(f.m3)].Name != "" {
		t.Fatal("the cancelled newcomer was admitted")
	}

	// A key that never used an invite: refused, proposed or fully signed.
	stranger := f.m4()
	add = teamlog.MemberAdd{Header: hd, Member: stranger.Public(), Name: "erin", Scope: "ops"}.Marshal()
	f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: mkEntry(teamlog.KindMemberAdd, add, f.f1).Marshal()}.Marshal(), proto.CodeRefused)
	f.refused(f.sess(f.f1), proto.TypeAppendLog, proto.AppendLog{Entry: mkEntry(teamlog.KindMemberAdd, add, f.f1, f.f2).Marshal()}.Marshal(), proto.CodeRefused)

	// Past the used invite's key life (InviteKeyLife.BeforeAdmit, before
	// a tick prunes the record): refused.
	f.invited(f.f1, stranger, "ops")
	f.clk.Add(InviteKeyLife.BeforeAdmit)
	add = teamlog.MemberAdd{Header: f.header(), Member: stranger.Public(), Name: "erin", Scope: "ops"}.Marshal()
	f.refused(f.sess(f.f1), proto.TypeAppendLog, proto.AppendLog{Entry: mkEntry(teamlog.KindMemberAdd, add, f.f1, f.f2).Marshal()}.Marshal(), proto.CodeExpired)

	// An existing member enters another scope without an invite.
	f.apply(mkEntry(teamlog.KindMemberAdd, teamlog.MemberAdd{Header: f.header(), Member: f.m1.Public(), Name: "m1", Scope: "eng"}.Marshal(), f.f1, f.f2))
}

// TestEditGrantMarkedBeforeVersion (final review m-3): a one-time edit
// grant is marked used before the version is stored, and given back if
// the version write fails, so no failure (or crash) between the two
// writes leaves a stored version with its edit grant still usable.
func TestEditGrantMarkedBeforeVersion(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x23}
	v1 := f.putItem(item, "ops", items.TierStandard)
	_, g := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
	v2 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited"), f.m1)
	defer func() { storeFail = nil }()
	// The mark fails: nothing is stored.
	storeFail = func(op string) bool { return op == "mark-edit" }
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g), proto.CodeInternal)
	if v := f.s.st.CurrentV(item); v != 1 {
		t.Fatalf("version %d stored although its edit grant could not be marked", v)
	}
	// The version write fails after the mark: the mark is given back.
	storeFail = func(op string) bool { return op == "put-version" }
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g), proto.CodeInternal)
	if gr, _ := f.s.st.Grant(g); gr.EditUsed || f.s.st.CurrentV(item) != 1 {
		t.Fatalf("after a failed version write: edit used %v, version %d", gr.EditUsed, f.s.st.CurrentV(item))
	}
	// The write fails after the version reached its place: the edit stays
	// spent (fail closed), whatever the error.
	v3 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited too"), f.m1)
	_, g3 := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
	storeFail = func(op string) bool { return op == "put-version-written" }
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v3, &g3), proto.CodeInternal)
	if gr, _ := f.s.st.Grant(g3); !gr.EditUsed {
		t.Fatal("the edit was given back although the version may be stored")
	}
	storeFail = nil
	if f.s.st.CurrentV(item) != 2 {
		t.Fatalf("version %d", f.s.st.CurrentV(item))
	}
	_ = v2
}

// TestEditGrantMarkedBeforeVersionRetry: after a not-written failure the
// edit can be used once.
func TestEditGrantMarkedBeforeVersionRetry(t *testing.T) {
	f := newFx(t)
	f.team()
	item := [16]byte{0x24}
	v1 := f.putItem(item, "ops", items.TierStandard)
	_, g := f.approve(v1, f.f2, f.m1, 1, items.RightsEdit, time.Hour)
	v2 := f.newVersion(item, "ops", 2, items.TierStandard, []byte("edited"), f.m1)
	defer func() { storeFail = nil }()
	storeFail = func(op string) bool { return op == "put-version" }
	f.refused(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g), proto.CodeInternal)
	storeFail = nil
	f.ok(f.sess(f.m1), proto.TypePutVersion, f.putReq(v2, &g))
	if gr, _ := f.s.st.Grant(g); !gr.EditUsed || f.s.st.CurrentV(item) != 2 {
		t.Fatal("edit not recorded")
	}
}

// TestGrantBoundToDef: the approvals needed are counted with the stored
// share definition's K, not the approvals' claim. With the policy below
// the epoch's K (a later weakening, simulated on the server's state), one
// admin's approval re-signed to claim K 1 is refused, and a grant of it
// slipped into the store releases no W.
func TestGrantBoundToDef(t *testing.T) {
	f := newFx(t)
	f.team()
	f.apply(mkEntry(teamlog.KindScopeAdminAdd, teamlog.ScopeAdminChange{Header: f.header(), Scope: "ops", Key: kid(f.m1)}.Marshal(), f.f1, f.f2))
	f.setPolicy("ops", items.TierStandard, 2)
	item := [16]byte{0x44}
	b := f.putItem(item, "ops", items.TierStandard)
	if b.Def.K != 2 {
		t.Fatalf("def K %d", b.Def.K)
	}
	f.s.mu.Lock()
	ns := f.s.cur.Clone()
	delete(ns.Policies, teamlog.PolicyKey{Scope: "ops", Tier: uint8(items.TierStandard)})
	f.s.cur = ns
	f.s.mu.Unlock()

	honest, _ := f.mkApproval(b, f.f1, f.m2, 0, items.RightsUse, time.Hour)
	app, err := items.UnmarshalApproval(honest.Body)
	if err != nil {
		t.Fatal(err)
	}
	app.K = 1
	claim := wire.Sign(f.f1.Sign, items.DomainApproval, app.Marshal())
	f.refused(f.sess(f.f1), proto.TypePostApproval, proto.Reasoned{Signed: claim.Marshal()}.Marshal(), proto.CodeRefused)
	if _, err := f.s.st.Grant(app.GrantID); err == nil {
		t.Fatal("the K 1 claim was stored")
	}
	if err := f.s.st.PutApproval(store.Grant{ID: app.GrantID, ItemID: item, Grantee: kid(f.m2), Approval: claim.Marshal()}); err != nil {
		t.Fatal(err)
	}
	if _, perr := f.fetchW(f.m2, app.GrantID); perr == nil {
		t.Fatal("W released for one approval of a K 2 version")
	}
}
