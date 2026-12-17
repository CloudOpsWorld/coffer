package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/knock"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

// ---- fixtures: a team log built by its founders ----

var testTeam = [16]byte{0x77, 0x17, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}

var (
	idMu   sync.Mutex
	idPool []*identity.Identity
)

// founders returns two identities, cached across tests (X-Wing key
// generation is not free).
func founders(t testing.TB) (*identity.Identity, *identity.Identity) {
	t.Helper()
	idMu.Lock()
	defer idMu.Unlock()
	for len(idPool) < 2 {
		id, err := identity.New(testTeam)
		if err != nil {
			t.Fatal(err)
		}
		idPool = append(idPool, id)
	}
	return idPool[0], idPool[1]
}

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func kid(id *identity.Identity) [32]byte { return wire.KeyID(id.Public().Sign) }

// team is the founders' view of the log: the entries as encoded, and the
// state after them.
type team struct {
	t       testing.TB
	node    ed25519.PrivateKey
	f1, f2  *identity.Identity
	st      *teamlog.State
	entries [][]byte
}

func mkEntry(kind teamlog.Kind, body []byte, signers ...*identity.Identity) teamlog.Entry {
	e := teamlog.Entry{Kind: kind, Body: body}
	for _, s := range signers {
		e.Sigs = append(e.Sigs, wire.Sign(s.Sign, kind.Domain(), body))
	}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return e
}

// newTeam builds the genesis with witnesses wits and quorum q.
func newTeam(t testing.TB, q uint8, wits ...ed25519.PublicKey) *team {
	t.Helper()
	f1, f2 := founders(t)
	tm := &team{t: t, node: newKey(t), f1: f1, f2: f2}
	g := teamlog.Genesis{
		Header: teamlog.Header{TeamID: testTeam, Proposer: kid(f1)},
		Name:   "acme",
		Founders: [2]teamlog.Founder{
			{Public: f1.Public(), Name: "alice"},
			{Public: f2.Public(), Name: "bob"},
		},
		Nodes:     []teamlog.Node{{Key: pubOf(tm.node), Role: teamlog.RoleLog, Addr: "127.0.0.1:7000"}},
		Witnesses: wits,
		Quorum:    q,
		KnockPort: 7000,
		Created:   time.Now().Unix(),
	}
	tm.push(mkEntry(teamlog.KindGenesis, g.Marshal(), f1, f2))
	return tm
}

func (tm *team) header() teamlog.Header {
	return teamlog.Header{TeamID: tm.st.TeamID, Seq: tm.st.Seq, Prev: tm.st.LastHash, Proposer: kid(tm.f1)}
}

// push applies a valid entry to the founders' view and returns its bytes.
func (tm *team) push(e teamlog.Entry) []byte {
	tm.t.Helper()
	ns, err := teamlog.Apply(tm.st, e)
	if err != nil {
		tm.t.Fatalf("founders' apply %v: %v", e.Kind, err)
	}
	tm.st = ns
	b := e.Marshal()
	tm.entries = append(tm.entries, b)
	return b
}

func (tm *team) scopeEntry(name string, signers ...*identity.Identity) teamlog.Entry {
	return mkEntry(teamlog.KindScopeCreate, teamlog.ScopeChange{Header: tm.header(), Scope: name}.Marshal(), signers...)
}

func (tm *team) scope(name string) []byte { return tm.push(tm.scopeEntry(name, tm.f1, tm.f2)) }

func (tm *team) witnessSetEntry(q uint8, wits ...ed25519.PublicKey) teamlog.Entry {
	return mkEntry(teamlog.KindWitnessSet, teamlog.WitnessSet{Header: tm.header(), Witnesses: wits, Quorum: q}.Marshal(), tm.f1, tm.f2)
}

func (tm *team) leaves(n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range n {
		out[i] = merkle.LeafHash(tm.entries[i])
	}
	return out
}

// ---- a scripted (possibly malicious) server: an in-process Conn ----

type fake struct {
	t   testing.TB
	tm  *team
	now func() time.Time

	// entries served, if set (else tm.entries); lets a test serve a
	// different log than the founders'.
	serve [][]byte
	// tamper, if set, changes the candidate head before the server signs it.
	tamper func(h *teamlog.TreeHead)
	// published is returned by GetHead as the published head; CoSign sets
	// it when publish is true.
	published *teamlog.CoSigned
	// noCandidate makes GetHead return no candidate.
	noCandidate bool
	// publish: whether CoSign answers Published.
	publish bool
	// failAlarm makes the Alarm request fail.
	failAlarm bool
	// chain, if set, are the leaves of the node's shard chain: the head
	// carries its reference and ChainProofs serves its proofs.
	chain [][32]byte

	cand   *teamlog.CoSigned
	cosigs []wire.Signed
	alarms []wire.Signed
	reqs   []uint16
	out    [][2][]byte // queued responses: type (2 bytes), body
}

func newFake(t testing.TB, tm *team) *fake {
	t0 := time.Now()
	return &fake{t: t, tm: tm, now: func() time.Time { return t0 }, publish: true}
}

func (f *fake) log() [][]byte {
	if f.serve != nil {
		return f.serve
	}
	return f.tm.entries
}

func (f *fake) head() teamlog.CoSigned {
	es := f.log()
	ls := make([][32]byte, len(es))
	for i, e := range es {
		ls[i] = merkle.LeafHash(e)
	}
	h := teamlog.TreeHead{TeamID: f.tm.st.TeamID, GenesisHash: f.tm.st.GenesisHash,
		Size: uint64(len(es)), Root: merkle.Root(ls), Time: f.now().Unix()}
	if f.chain != nil {
		h.Chains = []chain.Ref{{Shard: chain.LogChainID(f.tm.st.TeamID), Size: uint64(len(f.chain)), Root: merkle.Root(f.chain)}}
	}
	if f.tamper != nil {
		f.tamper(&h)
	}
	return teamlog.CoSigned{Head: h, Server: wire.Sign(f.tm.node, teamlog.HeadDomain, h.Marshal())}
}

func (f *fake) SetDeadline(time.Time) error { return nil }

func (f *fake) WriteFrame(typ uint16, body []byte) error {
	f.reqs = append(f.reqs, typ)
	rt, rb := f.handle(typ, body)
	f.out = append(f.out, [2][]byte{{byte(rt >> 8), byte(rt)}, rb})
	return nil
}

func (f *fake) ReadFrame() (uint16, []byte, error) {
	if len(f.out) == 0 {
		return 0, nil, errors.New("fake: no response queued")
	}
	r := f.out[0]
	f.out = f.out[1:]
	return uint16(r[0][0])<<8 | uint16(r[0][1]), r[1], nil
}

func perr(code uint16, msg string) (uint16, []byte) {
	return proto.TypeError, proto.Error{Code: code, Msg: msg}.Marshal()
}

func (f *fake) handle(typ uint16, body []byte) (uint16, []byte) {
	switch typ {
	case proto.TypeGetHead:
		var hs proto.Heads
		hs.Published = f.published
		if !f.noCandidate {
			c := f.head()
			f.cand = &c
			hs.Candidate = &c
		}
		return proto.Resp(typ), hs.Marshal()
	case proto.TypeGetLog:
		r, err := proto.UnmarshalGetLog(body)
		es := f.log()
		if err != nil || r.From >= r.To || r.To > uint64(len(es)) {
			return perr(proto.CodeNotFound, "range")
		}
		var out proto.LogEntries
		for i := r.From; i < r.To && i < r.From+3; i++ { // small batches: exercise paging
			out.Entries = append(out.Entries, es[i])
		}
		return proto.Resp(typ), out.Marshal()
	case proto.TypeGetProofs:
		r, err := proto.UnmarshalGetProofs(body)
		es := f.log()
		if err != nil || r.Size > uint64(len(es)) {
			return perr(proto.CodeNotFound, "size")
		}
		ls := make([][32]byte, r.Size)
		for i := range ls {
			ls[i] = merkle.LeafHash(es[i])
		}
		var out proto.Proofs
		if r.OldSize > 0 {
			p, err := merkle.ConsistencyProof(r.OldSize, ls)
			if err != nil {
				return perr(proto.CodeNotFound, err.Error())
			}
			out.Consistency = p
		}
		return proto.Resp(typ), out.Marshal()
	case proto.TypeChainProofs:
		r, err := proto.UnmarshalChainProofsReq(body)
		if err != nil || r.Shard != chain.LogChainID(f.tm.st.TeamID) || r.Size > uint64(len(f.chain)) {
			return perr(proto.CodeNotFound, "chain size")
		}
		var out proto.ChainProofs
		if r.OldSize > 0 {
			p, err := merkle.ConsistencyProof(r.OldSize, f.chain[:r.Size])
			if err != nil {
				return perr(proto.CodeNotFound, err.Error())
			}
			out.Consistency = p
		}
		return proto.Resp(typ), out.Marshal()
	case proto.TypeCoSign:
		b, err := proto.UnmarshalBlob(body, proto.MaxBodyCoSignSig)
		if err != nil {
			return perr(proto.CodeMalformed, err.Error())
		}
		s, err := wire.UnmarshalSigned(b.Data)
		if err != nil {
			return perr(proto.CodeMalformed, err.Error())
		}
		if f.cand == nil || !bytes.Equal(s.Body, f.cand.Head.Marshal()) {
			return perr(proto.CodeStale, "stale")
		}
		f.cosigs = append(f.cosigs, s)
		if f.publish { // a quorum of 1: the head is published
			ch := *f.cand
			ch.Witnesses = []wire.Signed{s}
			f.published = &ch
		}
		return proto.Resp(typ), proto.Published{Published: f.publish}.Marshal()
	case proto.TypeAlarm:
		if f.failAlarm {
			return perr(proto.CodeUnavailable, "not now")
		}
		b, err := proto.UnmarshalBlob(body, proto.MaxBodyAlarm)
		if err != nil {
			return perr(proto.CodeMalformed, err.Error())
		}
		s, err := wire.UnmarshalSigned(b.Data)
		if err != nil {
			return perr(proto.CodeMalformed, err.Error())
		}
		// As the real server: an alarm must name this server's team.
		if a, err := proto.UnmarshalAlarm(s.Body); err != nil || a.TeamID != f.tm.st.TeamID {
			return perr(proto.CodeRefused, "alarm: for another team")
		}
		f.alarms = append(f.alarms, s)
		return proto.Resp(typ), []byte{}
	}
	return perr(proto.CodeRefused, fmt.Sprintf("type %d", typ))
}

// sent reports whether a request of type typ was sent.
func (f *fake) sent(typ uint16) bool { return slices.Contains(f.reqs, typ) }

// openWitness opens a witness pinned to tm's team id and genesis (R29).
func openWitness(t testing.TB, dir string, key ed25519.PrivateKey, tm *team) *Witness {
	t.Helper()
	w, err := New(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	if err := w.Pin(tm.st.TeamID, tm.st.GenesisHash); err != nil {
		t.Fatal(err)
	}
	return w
}

func step(t testing.TB, w *Witness, c Conn) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return w.Step(ctx, c)
}

// checkSig checks that s is wk's head signature over h.
func checkSig(t testing.TB, s wire.Signed, wk ed25519.PrivateKey, h teamlog.TreeHead) {
	t.Helper()
	if s.Domain != teamlog.HeadDomain || !bytes.Equal(s.Body, h.Marshal()) {
		t.Fatalf("co-signature over %q, another head", s.Domain)
	}
	if err := s.Verify(pubOf(wk)); err != nil {
		t.Fatalf("co-signature: %v", err)
	}
}

// requireAlarm checks that Step raised the alarm: ErrAlarm, nothing
// co-signed, a signed alarm sent to the server, and the alarm persisted.
func requireAlarm(t testing.TB, err error, f *fake, w *Witness, signedBefore int, wk ed25519.PrivateKey, want string) {
	t.Helper()
	if !errors.Is(err, ErrAlarm) {
		t.Fatalf("Step: %v, want the alarm", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("alarm %q does not say %q", err, want)
	}
	if len(f.cosigs) != signedBefore {
		t.Fatal("the witness co-signed despite the alarm")
	}
	if len(f.alarms) != 1 {
		t.Fatalf("%d alarm frames sent", len(f.alarms))
	}
	s := f.alarms[0]
	if s.Domain != proto.DomainAlarm {
		t.Fatalf("alarm under domain %q", s.Domain)
	}
	if err := s.Verify(pubOf(wk)); err != nil {
		t.Fatalf("alarm signature: %v", err)
	}
	a, err := proto.UnmarshalAlarm(s.Body)
	if err != nil {
		t.Fatalf("alarm body: %v", err)
	}
	if !strings.Contains(a.Reason, want) {
		t.Fatalf("alarm reason %q does not say %q", a.Reason, want)
	}
	if team, _, ok := w.Pinned(); !ok || a.TeamID != team {
		t.Fatalf("alarm for team %x, pinned %x", a.TeamID, team)
	}
	if !w.Alarmed() {
		t.Fatal("alarm not recorded")
	}
	// No further step does anything.
	f2 := newFake(t, f.tm)
	if err := step(t, w, f2); !errors.Is(err, ErrAlarm) || len(f2.reqs) != 0 {
		t.Fatalf("after the alarm: %v, %d requests", err, len(f2.reqs))
	}
}

// ---- tests: the witness against a scripted server ----

// TestWitnessCoSignsConsistent: the witness replays the log, co-signs the
// head, then co-signs a consistent extension (checking the consistency
// proof from its last head), and keeps its head across a restart.
func TestWitnessCoSignsConsistent(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	tm.scope("ops")
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	if len(f.cosigs) != 1 {
		t.Fatalf("%d co-signatures", len(f.cosigs))
	}
	checkSig(t, f.cosigs[0], wk, f.cand.Head)
	if w.Size() != 2 {
		t.Fatalf("witness size %d", w.Size())
	}

	// Extend the log by several entries (paged GetLog) and co-sign again.
	for _, s := range []string{"eng", "hr", "fin", "legal"} {
		tm.scope(s)
	}
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	if len(f.cosigs) != 2 || w.Size() != 6 {
		t.Fatalf("%d co-signatures, size %d", len(f.cosigs), w.Size())
	}
	checkSig(t, f.cosigs[1], wk, f.cand.Head)
	if !f.sent(proto.TypeGetProofs) {
		t.Fatal("no consistency proof asked for")
	}
	// The co-signed head checks as a client would check it.
	ch := *f.cand
	ch.Witnesses = []wire.Signed{f.cosigs[1]}
	if err := teamlog.CheckHead(nil, tm.st, ch, time.Now()); err != nil {
		t.Fatalf("co-signed head does not check: %v", err)
	}

	// A republished head of the same size is co-signed too.
	if err := step(t, w, f); err != nil || len(f.cosigs) != 3 {
		t.Fatalf("republish: %v, %d", err, len(f.cosigs))
	}

	// Restart: the witness resumes from its persisted head and log.
	w.Close()
	w = openWitness(t, dir, wk, tm)
	if w.Size() != 6 {
		t.Fatalf("after restart: size %d", w.Size())
	}
	tm.scope("ops2")
	f.reqs = nil
	if err := step(t, w, f); err != nil || len(f.cosigs) != 4 {
		t.Fatalf("after restart: %v, %d", err, len(f.cosigs))
	}
}

// TestWitnessRefusesFork: the witness co-signed a head of size m; the
// server then presents a head of size n whose root is not the extension
// of that head. The witness refuses and raises the alarm.
func TestWitnessRefusesFork(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	tm.scope("ops")
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	// Another branch of history: the same entries, but the server claims
	// the root of a log whose first entries differ.
	tm.scope("eng")
	tm.scope("hr")
	other := slices.Clone(tm.leaves(len(tm.entries)))
	other[1] = merkle.LeafHash([]byte("another history"))
	f.tamper = func(h *teamlog.TreeHead) { h.Root = merkle.Root(other) }
	err := step(t, w, f)
	requireAlarm(t, err, f, w, 1, wk, "root")
}

// TestWitnessRefusesForkSameSize: a head of the size the witness already
// co-signed, with another root, is a fork.
func TestWitnessRefusesForkSameSize(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	f.tamper = func(h *teamlog.TreeHead) { h.Root[0] ^= 1 }
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "root")
}

// TestWitnessRefusesForkedPublishedHead: a published head (co-signed by
// others) that disagrees with the witness's log is a fork too.
func TestWitnessRefusesForkedPublishedHead(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	tm.scope("ops")
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	bad := f.head()
	bad.Head.Root[3] ^= 1
	bad.Server = wire.Sign(tm.node, teamlog.HeadDomain, bad.Head.Marshal())
	f.published = &bad
	f.noCandidate = true
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "root")
}

// TestWitnessRefusesRollback: a head smaller than the one co-signed.
func TestWitnessRefusesRollback(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	tm.scope("ops")
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	f.serve = tm.entries[:1]
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "smaller")
}

// TestWitnessRefusesRuleBreak: an entry signed by one admin only (which
// the honest server refuses) is served as if it were in the store; the
// witness's own replay refuses it.
func TestWitnessRefusesRuleBreak(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); err != nil {
		t.Fatal(err)
	}
	bad := tm.scopeEntry("ops", tm.f1) // needs two team admins
	if _, err := teamlog.Apply(tm.st, bad); err == nil {
		t.Fatal("fixture: the bad entry is valid")
	}
	f.serve = append(slices.Clone(tm.entries), bad.Marshal())
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "rule")

	// Evidence (I3): the alarm names the entry (index, EntryHash) and
	// carries the server-signed candidate head that covers it; the entry's
	// bytes are kept, user-only, in the witness directory.
	a, err := proto.UnmarshalAlarm(f.alarms[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasEntry || a.EntryIndex != 1 || a.EntryHash != teamlog.EntryHash(bad.Kind, bad.Body) {
		t.Fatalf("alarm entry evidence: %v %d %x", a.HasEntry, a.EntryIndex, a.EntryHash)
	}
	seen, err := proto.UnmarshalCoSigned(a.Seen)
	if err != nil || seen.Head.Size != 2 || !seen.Head.Equal(f.cand.Head) {
		t.Fatalf("alarm seen head: %v %+v", err, seen.Head)
	}
	if err := seen.Server.Verify(pubOf(tm.node)); err != nil {
		t.Fatalf("seen head not server-signed: %v", err)
	}
	raw, err := readFile(filepath.Join(dir, evidenceDir, fmt.Sprintf("entry-%020d", 1)), proto.MaxFrame, true)
	if err != nil || !bytes.Equal(raw, bad.Marshal()) {
		t.Fatalf("evidence file: %v", err)
	}
}

// TestWitnessRefusesOtherTeam (R10, R19): a head for another team id or
// another genesis is refused with the alarm.
func TestWitnessRefusesOtherTeam(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(h *teamlog.TreeHead)
	}{
		{"team id", func(h *teamlog.TreeHead) { h.TeamID[0] ^= 1 }},
		{"genesis", func(h *teamlog.TreeHead) { h.GenesisHash[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wk := newKey(t)
			tm := newTeam(t, 1, pubOf(wk))
			w := openWitness(t, t.TempDir(), wk, tm)
			f := newFake(t, tm)
			f.tamper = tc.tamper
			requireAlarm(t, step(t, w, f), f, w, 0, wk, "another team")
		})
	}
}

// TestWitnessRefusesBadServerSignature: a candidate not signed by the log
// node of the state is refused.
func TestWitnessRefusesBadServerSignature(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	tm.node = newKey(t) // the server now signs with a key not in the node set
	requireAlarm(t, step(t, w, f), f, w, 0, wk, "server signature")
}

// TestWitnessRefusesSkewedHead (R18, N7): a head more than MaxHeadSkew
// from the witness's clock, in either direction, is not co-signed. This
// is not an alarm (the witness's own clock may be wrong): the step fails
// with ErrSkew and a later step with a good time co-signs.
func TestWitnessRefusesSkewedHead(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	base := time.Unix(1_900_000_000, 0)
	w.Now = func() time.Time { return base }
	f := newFake(t, tm)
	for _, d := range []time.Duration{teamlog.MaxHeadSkew + time.Second, -teamlog.MaxHeadSkew - time.Second} {
		f.now = func() time.Time { return base.Add(d) }
		if err := step(t, w, f); !errors.Is(err, ErrSkew) {
			t.Fatalf("skew %v: %v", d, err)
		}
		if len(f.cosigs) != 0 || len(f.alarms) != 0 || w.Alarmed() {
			t.Fatalf("skew %v: co-signed or alarmed", d)
		}
	}
	f.now = func() time.Time { return base.Add(teamlog.MaxHeadSkew - time.Second) }
	if err := step(t, w, f); err != nil || len(f.cosigs) != 1 {
		t.Fatalf("within skew: %v, %d", err, len(f.cosigs))
	}
}

// TestWitnessAlarmPersists: after an alarm, a restarted witness still
// refuses to sign, without contacting the server again once the alarm is
// delivered; an undelivered alarm is sent again first.
func TestWitnessAlarmPersists(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	f := newFake(t, tm)
	f.tamper = func(h *teamlog.TreeHead) { h.TeamID[1] ^= 1 }
	requireAlarm(t, step(t, w, f), f, w, 0, wk, "another team")
	w.Close()

	w = openWitness(t, dir, wk, tm)
	if !w.Alarmed() {
		t.Fatal("alarm lost on restart")
	}
	f2 := newFake(t, tm)
	if err := step(t, w, f2); !errors.Is(err, ErrAlarm) || len(f2.reqs) != 0 {
		t.Fatalf("restarted after a delivered alarm: %v, requests %v", err, f2.reqs)
	}
	w.Close()

	// An alarm whose delivery failed is resent at the next start.
	wk2 := newKey(t)
	tm2 := newTeam(t, 1, pubOf(wk2))
	dir2 := t.TempDir()
	w2 := openWitness(t, dir2, wk2, tm2)
	f3 := newFake(t, tm2)
	f3.tamper = func(h *teamlog.TreeHead) { h.GenesisHash[1] ^= 1 }
	f3.failAlarm = true
	if err := step(t, w2, f3); !errors.Is(err, ErrAlarm) {
		t.Fatal(err)
	}
	w2.Close()
	w2 = openWitness(t, dir2, wk2, tm2)
	f4 := newFake(t, tm2)
	if err := step(t, w2, f4); !errors.Is(err, ErrAlarm) {
		t.Fatal(err)
	}
	if len(f4.alarms) != 1 || len(f4.cosigs) != 0 || slices.Contains(f4.reqs, proto.TypeGetHead) {
		t.Fatalf("undelivered alarm: resent %d, requests %v", len(f4.alarms), f4.reqs)
	}
	f5 := newFake(t, tm2)
	if err := step(t, w2, f5); !errors.Is(err, ErrAlarm) || len(f5.reqs) != 0 {
		t.Fatalf("after redelivery: %v, %v", err, f5.reqs)
	}
}

// TestWitnessHandover (R17): replacing witness w1 by w2: the outgoing w1
// still co-signs the handover head (its quorum is needed), then retires
// for good; w2, new, replays from genesis and co-signs heads that add it
// (N5).
func TestWitnessHandover(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	tm := newTeam(t, 1, pubOf(k1))
	tm.scope("ops")
	w1 := openWitness(t, t.TempDir(), k1, tm)
	f := newFake(t, tm)
	if err := step(t, w1, f); err != nil {
		t.Fatal(err)
	}
	prev := tm.st
	tm.push(tm.witnessSetEntry(1, pubOf(k2)))

	w2 := openWitness(t, t.TempDir(), k2, tm)
	f.publish = false
	if err := step(t, w2, f); err != nil {
		t.Fatalf("new witness: %v", err)
	}
	f.publish = true
	if err := step(t, w1, f); !errors.Is(err, ErrRetired) {
		t.Fatalf("outgoing witness after the handover head: %v", err)
	}
	if len(f.cosigs) != 3 {
		t.Fatalf("%d co-signatures", len(f.cosigs))
	}
	ch := *f.cand
	ch.Witnesses = []wire.Signed{f.cosigs[1], f.cosigs[2]}
	checkSig(t, f.cosigs[1], k2, ch.Head)
	checkSig(t, f.cosigs[2], k1, ch.Head)
	if err := teamlog.CheckHandoverHead(prev, tm.st, ch, time.Now()); err != nil {
		t.Fatalf("handover head: %v", err)
	}
	// Retired for good, across a restart.
	f2 := newFake(t, tm)
	if err := step(t, w1, f2); !errors.Is(err, ErrRetired) || len(f2.reqs) != 0 {
		t.Fatalf("retired witness: %v, %v", err, f2.reqs)
	}
}

// TestWitnessStopsWhenRemoved: a witness that missed its own removal and a
// later change (two witness changes since its last head) is no longer
// needed by any quorum: it signs nothing and retires.
func TestWitnessStopsWhenRemoved(t *testing.T) {
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	tm := newTeam(t, 1, pubOf(k1))
	dir := t.TempDir()
	w1 := openWitness(t, dir, k1, tm)
	f := newFake(t, tm)
	if err := step(t, w1, f); err != nil {
		t.Fatal(err)
	}
	tm.push(tm.witnessSetEntry(1, pubOf(k2)))
	tm.push(tm.witnessSetEntry(1, pubOf(k3)))
	if err := step(t, w1, f); !errors.Is(err, ErrRetired) {
		t.Fatalf("removed witness: %v", err)
	}
	if len(f.cosigs) != 1 || len(f.alarms) != 0 {
		t.Fatalf("removed witness co-signed (%d) or alarmed (%d)", len(f.cosigs), len(f.alarms))
	}
	w1.Close()
	w1 = openWitness(t, dir, k1, tm)
	f2 := newFake(t, tm)
	if err := step(t, w1, f2); !errors.Is(err, ErrRetired) || len(f2.reqs) != 0 {
		t.Fatalf("after restart: %v, %v", err, f2.reqs)
	}
}

// TestWitnessNotYetAdded: a witness whose key is in no witness set signs
// nothing, raises no alarm and keeps waiting.
func TestWitnessNotYetAdded(t *testing.T) {
	tm := newTeam(t, 1, pubOf(newKey(t)))
	wk := newKey(t)
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	if err := step(t, w, f); !errors.Is(err, ErrNotWitness) {
		t.Fatalf("not a witness: %v", err)
	}
	if len(f.cosigs) != 0 || w.Alarmed() {
		t.Fatal("co-signed or alarmed")
	}
}

// TestWitnessCode: the witness code round-trips and refuses garbage.
func TestWitnessCode(t *testing.T) {
	srv := ServerInfo{Addr: "192.0.2.7:7443", Node: pubOf(newKey(t)), Knock: bytes.Repeat([]byte{7}, 32),
		TeamID: testTeam, Genesis: [32]byte{9, 9}}
	got, err := ParseCode(EncodeCode(srv))
	if err != nil || got.Addr != srv.Addr || !got.Node.Equal(srv.Node) || !bytes.Equal(got.Knock, srv.Knock) ||
		got.TeamID != srv.TeamID || got.Genesis != srv.Genesis {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	noPin := srv
	noPin.Genesis = [32]byte{}
	for _, bad := range []string{"", "coffer-bootstrap-1:AAAA", CodePrefix + "!!", CodePrefix + "AAAA",
		EncodeCode(ServerInfo{Addr: "example.com:7443", Node: srv.Node, Knock: srv.Knock, TeamID: testTeam, Genesis: srv.Genesis}),
		EncodeCode(ServerInfo{Addr: srv.Addr, Node: srv.Node, Knock: []byte{1}, TeamID: testTeam, Genesis: srv.Genesis}),
		EncodeCode(noPin)} {
		if _, err := ParseCode(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// TestInitKey: Init creates a user-only key once; LoadKey reads it.
func TestInitKey(t *testing.T) {
	dir := t.TempDir() + "/w"
	pub, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadKey(dir)
	if err != nil || !pubOf(k).Equal(pub) {
		t.Fatalf("LoadKey: %v", err)
	}
	if _, err := Init(dir); err == nil {
		t.Fatal("Init twice")
	}
}

// ---- tests: the witness against the real server, over the network ----

type live struct {
	t     *testing.T
	tm    *team
	s     *server.Server
	addr  string
	knock []byte
}

// startLive starts a real server on loopback and runs the bootstrap and
// genesis of tm through it.
func startLive(t *testing.T, tm *team) *live {
	t.Helper()
	dir := t.TempDir()
	skey := make([]byte, 32)
	rand.Read(skey)
	token, kk, err := server.Init(dir, skey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(server.Config{Dir: dir, NodeKey: tm.node, StorageKey: skey})
	if err != nil {
		t.Fatal(err)
	}
	// Every client here connects from 127.0.0.1, and a running witness
	// reconnects every few milliseconds: lift the per-source rate limit,
	// as servertest does, or a second client is refused as rate limited.
	ln, err := transport.ListenWith("127.0.0.1:0", s.TLSConfig(), knock.NewChecker(s.KnockKeys),
		transport.ListenOptions{SourceRate: 1e6, SourceBurst: 1e6})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
		s.Close()
	})
	l := &live{t: t, tm: tm, s: s, addr: ln.Addr().String(), knock: kk}
	c := l.dial(tm.f1.Sign)
	defer c.Close()
	l.rt(c, proto.TypeBootstrap, proto.Bootstrap{Token: token}.Marshal())
	l.rt(c, proto.TypeAppendLog, tm.entries[0])
	return l
}

func (l *live) info() ServerInfo {
	return ServerInfo{Addr: l.addr, Node: pubOf(l.tm.node), Knock: l.knock, TeamID: l.tm.st.TeamID, Genesis: l.tm.st.GenesisHash}
}

func (l *live) dial(key ed25519.PrivateKey) *transport.Conn {
	l.t.Helper()
	c, err := DialServer(context.Background(), l.info(), key)
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *live) rt(c *transport.Conn, typ uint16, body []byte) []byte {
	l.t.Helper()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.WriteFrame(typ, body); err != nil {
		l.t.Fatal(err)
	}
	rt, rb, err := c.ReadFrame()
	if err != nil {
		l.t.Fatal(err)
	}
	if rt != proto.Resp(typ) {
		e, _ := proto.UnmarshalError(rb)
		l.t.Fatalf("request %d: %v", typ, e)
	}
	return rb
}

// append appends e as founder f1 and mirrors it.
func (l *live) append(e teamlog.Entry) {
	l.t.Helper()
	b := l.tm.push(e)
	c := l.dial(l.tm.f1.Sign)
	defer c.Close()
	l.rt(c, proto.TypeAppendLog, b)
}

func (l *live) heads() proto.Heads {
	l.t.Helper()
	c := l.dial(l.tm.f1.Sign)
	defer c.Close()
	hs, err := proto.UnmarshalHeads(l.rt(c, proto.TypeGetHead, nil))
	if err != nil {
		l.t.Fatal(err)
	}
	return hs
}

// stepLive dials as the witness and runs one Step.
func (l *live) stepLive(w *Witness, key ed25519.PrivateKey) error {
	l.t.Helper()
	c := l.dial(key)
	defer c.Close()
	return step(l.t, w, c)
}

// TestServerCoSignedByWitness: the real witness co-signs the real
// server's heads over the network, and clients accept them.
func TestServerCoSignedByWitness(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	l := startLive(t, tm)
	w := openWitness(t, t.TempDir(), wk, tm)
	if err := l.stepLive(w, wk); err != nil {
		t.Fatal(err)
	}
	hs := l.heads()
	if hs.Published == nil || hs.Published.Head.Size != 1 {
		t.Fatalf("not published: %+v", hs.Published)
	}
	if err := teamlog.CheckHead(nil, tm.st, *hs.Published, time.Now()); err != nil {
		t.Fatal(err)
	}
	prev := tm.st
	l.append(tm.scopeEntry("ops", tm.f1, tm.f2))
	if err := l.stepLive(w, wk); err != nil {
		t.Fatal(err)
	}
	hs = l.heads()
	if hs.Published == nil || hs.Published.Head.Size != 2 {
		t.Fatalf("extension not published: %+v", hs.Published)
	}
	if err := teamlog.CheckHead(prev, tm.st, *hs.Published, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// TestServerWaitsForQuorum: with quorum 2 and one witness running (Run,
// the real loop over the network), the head is not published; the
// second witness's co-signature publishes it.
func TestServerWaitsForQuorum(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	tm := newTeam(t, 2, pubOf(k1), pubOf(k2))
	l := startLive(t, tm)
	w1 := openWitness(t, t.TempDir(), k1, tm)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w1.Run(ctx, l.info(), 20*time.Millisecond) }()
	deadline := time.Now().Add(10 * time.Second)
	for w1.Size() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w1.Size() != 1 {
		t.Fatal("the running witness never co-signed")
	}
	time.Sleep(200 * time.Millisecond) // several more rounds
	if hs := l.heads(); hs.Published != nil {
		t.Fatal("head published with one co-signature of a quorum of 2")
	}
	w2 := openWitness(t, t.TempDir(), k2, tm)
	if err := l.stepLive(w2, k2); err != nil {
		t.Fatal(err)
	}
	hs := l.heads()
	if hs.Published == nil {
		t.Fatal("head not published with the quorum")
	}
	if err := teamlog.CheckHead(nil, tm.st, *hs.Published, time.Now()); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
	// Run kept the server's current knock key (the bootstrap key is
	// replaced at genesis).
	if bytes.Equal(w1.Server().Knock, l.knock) {
		t.Fatal("the witness did not fetch the team knock key")
	}
}

// TestServerHandover (R17): the real server publishes the handover head
// only with the old and the new witness's co-signatures; the outgoing
// witness then retires.
func TestServerHandover(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	tm := newTeam(t, 1, pubOf(k1))
	l := startLive(t, tm)
	w1 := openWitness(t, t.TempDir(), k1, tm)
	if err := l.stepLive(w1, k1); err != nil {
		t.Fatal(err)
	}
	prev := tm.st
	l.append(tm.witnessSetEntry(1, pubOf(k2)))
	w2 := openWitness(t, t.TempDir(), k2, tm)
	if err := l.stepLive(w2, k2); err != nil {
		t.Fatal(err)
	}
	if hs := l.heads(); hs.Published.Head.Size != 1 {
		t.Fatal("handover head published with the new set only")
	}
	if err := l.stepLive(w1, k1); !errors.Is(err, ErrRetired) {
		t.Fatalf("outgoing witness: %v", err)
	}
	hs := l.heads()
	if hs.Published.Head.Size != 2 {
		t.Fatal("handover head not published with both quorums")
	}
	if err := teamlog.CheckHandoverHead(prev, tm.st, *hs.Published, time.Now()); err != nil {
		t.Fatal(err)
	}
	// The new witness alone carries the next heads.
	l.append(tm.scopeEntry("ops", tm.f1, tm.f2))
	if err := l.stepLive(w2, k2); err != nil {
		t.Fatal(err)
	}
	if hs := l.heads(); hs.Published.Head.Size != 3 {
		t.Fatal("post-handover head not published")
	}
}

// TestServerReceivesAlarm: the real server accepts a witness's signed
// alarm and delivers it to every team admin's mailbox.
func TestServerReceivesAlarm(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	l := startLive(t, tm)
	w := openWitness(t, t.TempDir(), wk, tm)
	if err := l.stepLive(w, wk); err != nil {
		t.Fatal(err)
	}
	c := l.dial(wk)
	defer c.Close()
	w.raise(&alarmError{reason: "test: a rule broken"}) // records it; sendAlarm delivers it
	if err := w.sendAlarm(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*identity.Identity{tm.f1, tm.f2} {
		mc := l.dial(f.Sign)
		r, err := proto.UnmarshalSyncResp(l.rt(mc, proto.TypeSync, proto.Sync{}.Marshal()))
		mc.Close()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range r.Mail {
			if m.Kind != proto.MailAlarm {
				continue
			}
			s, err := wire.UnmarshalSigned(m.Body)
			if err != nil || s.Verify(pubOf(wk)) != nil || s.Domain != proto.DomainAlarm {
				t.Fatalf("alarm mail: %v", err)
			}
			found = true
		}
		if !found {
			t.Fatal("alarm not delivered to a team admin")
		}
	}
}

// TestWitnessAlarmsOnlyOnSignedHeads (N2): a published head with a wrong
// root but no valid server signature proves nothing: it is ignored (no
// alarm) and the candidate is still co-signed. A candidate with a wrong
// root and a bad signature alarms on the signature, not as a fork.
func TestWitnessAlarmsOnlyOnSignedHeads(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	tm.scope("ops")
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	f.publish = false
	bad := f.head()
	bad.Head.Root[0] ^= 1 // the server signature no longer matches
	f.published = &bad
	if err := step(t, w, f); err != nil {
		t.Fatalf("unsigned published head: %v", err)
	}
	if len(f.cosigs) != 1 || len(f.alarms) != 0 || w.Alarmed() {
		t.Fatalf("co-signed %d, alarms %d", len(f.cosigs), len(f.alarms))
	}

	f.published = nil
	other := newKey(t)
	f.tamper = func(h *teamlog.TreeHead) { h.Root[0] ^= 1 }
	tm.node, other = other, tm.node // signed by a key that is not the log node
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "server signature")
	tm.node = other
}

// TestWitnessPinsGenesis (R29: no trust on first use): a witness pinned
// to a team refuses, with the alarm, a server that serves another
// genesis (another team id, or the same team id with another genesis);
// it signs nothing unpinned; the pin persists and cannot be changed.
func TestWitnessPinsGenesis(t *testing.T) {
	wk := newKey(t)
	mine := newTeam(t, 1, pubOf(wk))
	for _, name := range []string{"same team id", "other team id"} {
		t.Run(name, func(t *testing.T) {
			fakeTeam := newTeam(t, 1, pubOf(wk)) // another genesis (another node key)
			if name == "other team id" {
				pinned := *mine.st
				pinned.TeamID[0] ^= 1
				other := &team{st: &pinned}
				w := openWitness(t, t.TempDir(), wk, other)
				f := newFake(t, fakeTeam)
				// The alarm names the pinned team, which this server is
				// not: it refuses it (it has no admins of that team).
				if err := step(t, w, f); !errors.Is(err, ErrAlarm) || !strings.Contains(err.Error(), "pinned") {
					t.Fatalf("other team: %v", err)
				}
				if !w.Alarmed() || len(f.cosigs) != 0 || len(f.alarms) != 0 || !f.sent(proto.TypeAlarm) {
					t.Fatal("other team: not alarmed, or co-signed, or no alarm sent")
				}
				return
			}
			w := openWitness(t, t.TempDir(), wk, mine)
			f := newFake(t, fakeTeam)
			requireAlarm(t, step(t, w, f), f, w, 0, wk, "pinned")
		})
	}

	dir := t.TempDir()
	w, err := New(dir, wk)
	if err != nil {
		t.Fatal(err)
	}
	f := newFake(t, mine)
	if err := step(t, w, f); !errors.Is(err, ErrNotPinned) || len(f.reqs) != 0 {
		t.Fatalf("unpinned witness: %v, %v", err, f.reqs)
	}
	if err := w.Pin(mine.st.TeamID, mine.st.GenesisHash); err != nil {
		t.Fatal(err)
	}
	if err := step(t, w, f); err != nil || len(f.cosigs) != 1 {
		t.Fatalf("pinned witness: %v", err)
	}
	w.Close()
	w, err = New(dir, wk)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Pin(mine.st.TeamID, [32]byte{1}); err == nil {
		t.Fatal("pin changed")
	}
	if err := w.Run(context.Background(), ServerInfo{Addr: "127.0.0.1:1", Node: pubOf(mine.node), Knock: make([]byte, 32),
		TeamID: mine.st.TeamID, Genesis: [32]byte{1}}, time.Millisecond); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("Run with a code for another genesis: %v", err)
	}
	if err := step(t, w, f); err != nil {
		t.Fatalf("pin lost on restart: %v", err)
	}
}

// TestServerForeignGenesisAlarm (R29, I1): a real server serving another
// genesis under the pinned team id: the witness raises the alarm, and the
// server accepts it (it names the pinned team) and stores it as admin mail.
func TestServerForeignGenesisAlarm(t *testing.T) {
	wk := newKey(t)
	mine := newTeam(t, 1, pubOf(wk))
	other := newTeam(t, 1, pubOf(wk)) // same team id, another genesis
	l := startLive(t, other)
	w := openWitness(t, t.TempDir(), wk, mine)
	if err := l.stepLive(w, wk); !errors.Is(err, ErrAlarm) || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("foreign genesis: %v", err)
	}
	mc := l.dial(other.f1.Sign)
	defer mc.Close()
	r, err := proto.UnmarshalSyncResp(l.rt(mc, proto.TypeSync, proto.Sync{}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Mail {
		if m.Kind != proto.MailAlarm {
			continue
		}
		s, err := wire.UnmarshalSigned(m.Body)
		if err != nil || s.Verify(pubOf(wk)) != nil {
			t.Fatalf("alarm mail: %v", err)
		}
		a, err := proto.UnmarshalAlarm(s.Body)
		if err != nil || a.TeamID != mine.st.TeamID || !a.HasEntry || a.EntryIndex != 0 ||
			a.EntryHash != teamlog.EntryHash(teamlog.KindGenesis, mustEntry(t, other.entries[0]).Body) {
			t.Fatalf("alarm: %v %+v", err, a)
		}
		return
	}
	t.Fatal("alarm not stored for the team admins")
}

func mustEntry(t testing.TB, b []byte) teamlog.Entry {
	t.Helper()
	e, err := teamlog.UnmarshalEntry(b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestWitnessUnsignedPublishedNoEligibility (I2, N2): a published head
// without a valid server signature does not count as the last published
// head, so an older unsigned one cannot make a replaced witness eligible
// as outgoing.
func TestWitnessUnsignedPublishedNoEligibility(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	tm := newTeam(t, 1, pubOf(k1))
	w1 := openWitness(t, t.TempDir(), k1, tm)
	f := newFake(t, tm)
	if err := step(t, w1, f); err != nil {
		t.Fatal(err)
	}
	old := *f.published // size 1, epoch 0: w1 was in the set
	tm.push(tm.witnessSetEntry(1, pubOf(k2)))
	w2 := openWitness(t, t.TempDir(), k2, tm)
	if err := step(t, w2, f); err != nil { // the handover head (quorum 1 of each set in the fake)
		t.Fatal(err)
	}
	// The server shows the old size-1 head again, but unsigned.
	old.Server = wire.Sign(newKey(t), teamlog.HeadDomain, old.Head.Marshal())
	f.published = &old
	n := len(f.cosigs)
	if err := step(t, w1, f); !errors.Is(err, ErrRetired) {
		t.Fatalf("replaced witness with an unsigned old published head: %v", err)
	}
	if len(f.cosigs) != n || len(f.alarms) != 0 {
		t.Fatal("the replaced witness co-signed or alarmed")
	}
}

// TestWitnessAlarmSaveRetried (minor): a failed alarm write is retried;
// while unsaved the witness signs nothing and every step retries it.
func TestWitnessAlarmSaveRetried(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	fails := 2
	saveHook = func() error {
		if fails > 0 {
			fails--
			return errors.New("disk full (test)")
		}
		return nil
	}
	defer func() { saveHook = nil }()
	f := newFake(t, tm)
	f.tamper = func(h *teamlog.TreeHead) { h.TeamID[2] ^= 1 }
	requireAlarm(t, step(t, w, f), f, w, 0, wk, "another team")
	if b, err := readFile(filepath.Join(dir, alarmFile), 64<<10, false); err != nil || b == nil {
		t.Fatalf("alarm not saved after retries: %v", err)
	}

	wk2 := newKey(t)
	tm2 := newTeam(t, 1, pubOf(wk2))
	dir2 := t.TempDir()
	w2 := openWitness(t, dir2, wk2, tm2)
	saveHook = func() error { return errors.New("disk gone (test)") }
	f2 := newFake(t, tm2)
	f2.tamper = func(h *teamlog.TreeHead) { h.TeamID[2] ^= 1 }
	if err := step(t, w2, f2); !errors.Is(err, ErrAlarm) || len(f2.cosigs) != 0 {
		t.Fatalf("unsaved alarm: %v", err)
	}
	if b, _ := readFile(filepath.Join(dir2, alarmFile), 64<<10, false); b != nil {
		t.Fatal("alarm saved despite the failing disk")
	}
	saveHook = nil
	if err := step(t, w2, newFake(t, tm2)); !errors.Is(err, ErrAlarm) {
		t.Fatal(err)
	}
	if b, err := readFile(filepath.Join(dir2, alarmFile), 64<<10, false); err != nil || b == nil {
		t.Fatal("unsaved alarm not retried at the next step")
	}
}

// TestRunRetriesAlarmDelivery (minor): Run keeps trying to deliver an
// undelivered alarm for a bounded time, then exits with ErrAlarm.
func TestRunRetriesAlarmDelivery(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	f.tamper = func(h *teamlog.TreeHead) { h.GenesisHash[2] ^= 1 }
	f.failAlarm = true
	if err := step(t, w, f); !errors.Is(err, ErrAlarm) {
		t.Fatal(err)
	}
	var mu sync.Mutex
	tries := 0
	w.Logf = func(format string, a ...any) {
		if strings.Contains(format, "could not be sent") {
			mu.Lock()
			tries++
			mu.Unlock()
		}
	}
	defer func(d time.Duration) { AlarmDeliveryWindow = d }(AlarmDeliveryWindow)
	AlarmDeliveryWindow = 300 * time.Millisecond
	start := time.Now()
	srv := ServerInfo{Addr: "127.0.0.1:1", Node: pubOf(tm.node), Knock: make([]byte, 32), TeamID: tm.st.TeamID, Genesis: tm.st.GenesisHash}
	err := w.Run(context.Background(), srv, 20*time.Millisecond)
	if !errors.Is(err, ErrAlarm) || time.Since(start) < AlarmDeliveryWindow {
		t.Fatalf("Run: %v after %v", err, time.Since(start))
	}
	mu.Lock()
	defer mu.Unlock()
	if tries < 2 {
		t.Fatalf("%d delivery attempts", tries)
	}
}

// chainLeaves returns n distinct chain leaves, tagged so that two calls
// with another tag differ.
func chainLeaves(tag string, n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		out[i] = merkle.LeafHash([]byte(fmt.Sprintf("%s record %d", tag, i)))
	}
	return out
}

// TestWitnessChainForkAlarms: after the witness co-signed chain size 2,
// a chain whose record 1 was rewritten (now at size 3) raises "chain
// fork"; a chain shrunk to 1 raises "chain rollback"; a reference with an
// id that is not a known chain id of the team raises the alarm too. The
// log does not change: the chain is checked on every candidate.
func TestWitnessChainForkAlarms(t *testing.T) {
	for _, c := range []struct {
		name  string
		after func(f *fake)
		want  string
	}{
		{"rewritten record", func(f *fake) {
			f.chain = append([][32]byte{f.chain[0]}, chainLeaves("other", 2)...)
		}, "chain fork"},
		{"second root at the same size", func(f *fake) {
			f.chain = [][32]byte{f.chain[0], chainLeaves("other", 1)[0]}
		}, "chain fork"},
		{"shrunk", func(f *fake) { f.chain = f.chain[:1] }, "chain rollback"},
		{"shard gone", func(f *fake) {
			f.chain = nil
		}, "chain rollback"},
		{"unknown chain id", func(f *fake) {
			f.tamper = func(h *teamlog.TreeHead) { h.Chains[0].Shard[0] ^= 1 }
		}, "unknown chain"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wk := newKey(t)
			tm := newTeam(t, 1, pubOf(wk))
			tm.scope("ops")
			w := openWitness(t, t.TempDir(), wk, tm)
			f := newFake(t, tm)
			f.chain = chainLeaves("chain", 2)
			if err := step(t, w, f); err != nil || len(f.cosigs) != 1 {
				t.Fatalf("size 2: %v, %d co-signatures", err, len(f.cosigs))
			}
			c.after(f)
			requireAlarm(t, step(t, w, f), f, w, 1, wk, c.want)
		})
	}
}

// TestWitnessChainOtherGrowthError (N2): a growth check error that is
// neither a rollback nor a fork raises the alarm with a generic reason,
// never "chain fork".
func TestWitnessChainOtherGrowthError(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	f.chain = chainLeaves("chain", 2)
	if err := step(t, w, f); err != nil || len(f.cosigs) != 1 {
		t.Fatalf("size 2: %v, %d co-signatures", err, len(f.cosigs))
	}
	defer func(g func(prev, next teamlog.TreeHead) error) { checkChainGrowth = g }(checkChainGrowth)
	checkChainGrowth = func(prev, next teamlog.TreeHead) error { return errors.New("injected") }
	err := step(t, w, f)
	requireAlarm(t, err, f, w, 1, wk, "chain check failed")
	if strings.Contains(err.Error(), "chain fork") {
		t.Fatalf("alarm %q says chain fork", err)
	}
}

// TestWitnessChainGrowsFake: against the scripted server, the chain grows
// 0 -> 2 -> 5 with the log unchanged; the witness asks for a consistency
// proof only from a non-empty chain and co-signs each head.
func TestWitnessChainGrowsFake(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	w := openWitness(t, t.TempDir(), wk, tm)
	f := newFake(t, tm)
	all := chainLeaves("chain", 5)
	for i, n := range []int{0, 2, 5} {
		f.chain = all[:n:n]
		f.reqs = nil
		if err := step(t, w, f); err != nil || len(f.cosigs) != i+1 {
			t.Fatalf("size %d: %v, %d co-signatures", n, err, len(f.cosigs))
		}
		if asked := f.sent(proto.TypeChainProofs); asked != (n == 5) {
			t.Fatalf("size %d: chain proofs asked %v", n, asked)
		}
		checkSig(t, f.cosigs[i], wk, f.cand.Head)
	}
}

// TestWitnessChainRestartThenShrink: the witness co-signs chain size 2,
// is closed and opened again from its directory, and then sees the chain
// shrunk to 1: the chain refs of its persisted head still hold, and it
// raises "chain rollback".
func TestWitnessChainRestartThenShrink(t *testing.T) {
	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	f := newFake(t, tm)
	f.chain = chainLeaves("chain", 2)
	if err := step(t, w, f); err != nil || len(f.cosigs) != 1 {
		t.Fatalf("size 2: %v, %d co-signatures", err, len(f.cosigs))
	}
	w.Close()
	w = openWitness(t, dir, wk, tm)
	f.chain = f.chain[:1]
	requireAlarm(t, step(t, w, f), f, w, 1, wk, "chain rollback")
}

// TestWitnessRefusesEmergencyStop (P6-1): an emergency stop or its undoing
// in the server's log, though signed by both team admins, breaks a rule
// (it needs security keys): the witness raises the alarm and co-signs
// nothing. One in the witness's own log does not replay: it does not
// start.
func TestWitnessRefusesEmergencyStop(t *testing.T) {
	for _, k := range []teamlog.Kind{teamlog.KindEmergencyStop, teamlog.KindEmergencyResume} {
		wk := newKey(t)
		tm := newTeam(t, 1, pubOf(wk))
		w := openWitness(t, t.TempDir(), wk, tm)
		f := newFake(t, tm)
		if err := step(t, w, f); err != nil {
			t.Fatal(err)
		}
		bad := mkEntry(k, teamlog.EmergencyStop{Header: tm.header()}.Marshal(), tm.f1, tm.f2)
		f.serve = append(slices.Clone(tm.entries), bad.Marshal())
		requireAlarm(t, step(t, w, f), f, w, 1, wk, "security keys")
	}

	wk := newKey(t)
	tm := newTeam(t, 1, pubOf(wk))
	dir := t.TempDir()
	w := openWitness(t, dir, wk, tm)
	tm.scope("ops")
	if err := step(t, w, newFake(t, tm)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	st, err := teamlog.Replay([]teamlog.Entry{mustEntry(t, tm.entries[0])})
	if err != nil {
		t.Fatal(err)
	}
	bad := mkEntry(teamlog.KindEmergencyStop, teamlog.EmergencyStop{Header: teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash,
		Proposer: kid(tm.f1)}}.Marshal(), tm.f1, tm.f2)
	if err := os.WriteFile(filepath.Join(dir, logDir, fmt.Sprintf("%020d", 1)), bad.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	if w2, err := New(dir, wk); err == nil || !strings.Contains(err.Error(), "security keys") {
		if err == nil {
			w2.Close()
		}
		t.Fatalf("a local log holding an emergency stop: %v", err)
	}
}
