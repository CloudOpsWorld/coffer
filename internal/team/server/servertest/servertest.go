// Package servertest runs a team server and real witnesses on loopback for
// the tests of other packages (the team client, the agent). It is linked
// only into tests.
package servertest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/knock"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
)

// Clock is a settable clock shared by the server, the witnesses and the
// clients of a test.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts at the real wall time (heads are checked against the
// clients' clocks, and the knock against the real one).
func NewClock() *Clock { return &Clock{t: time.Now().Round(0)} }

func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Add moves the clock by d and returns the new time.
func (c *Clock) Add(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

// Fixture is a running server on 127.0.0.1 with its witnesses' keys.
type Fixture struct {
	T         testing.TB
	Clock     *Clock
	Server    *server.Server
	Addr      string
	Node      ed25519.PublicKey
	Token     [32]byte // the bootstrap token
	BootKnock []byte   // the bootstrap knock key
	Witnesses []ed25519.PrivateKey
	Dir       string // the server's store directory

	nodeKey     ed25519.PrivateKey
	wits        map[string]*witness.Witness
	stepTimeout time.Duration // one witness round (30 s; FromEntries: longer)
}

// New starts a server with n witness keys (not yet in any log: the genesis
// names them) on a fresh directory, serving until the test ends.
func New(t testing.TB, clk *Clock, n int) *Fixture {
	t.Helper()
	f := newKeys(t, clk, n)
	var err error
	dir := t.TempDir()
	skey := make([]byte, 32)
	rand.Read(skey)
	if f.Token, f.BootKnock, err = server.Init(dir, skey, clk.Now()); err != nil {
		t.Fatal(err)
	}
	f.start(dir, skey)
	return f
}

// FromEntries starts a server whose log is entries, written straight to a
// fresh store with store.AppendLog (no bootstrap, no invites: a test that
// needs a large team builds its log itself), with one witness. The node
// and witness keys are made first and passed to entries, whose genesis
// must name them (the address of the node is not known yet: any valid
// one will do, clients dial Fixture.Addr). The bootstrap knock key is
// recorded as made at the log's last entry, so no rotation (a seal to
// every member) is due at the first tick. The head is co-signed by the
// witness and published before FromEntries returns. Token is unused.
func FromEntries(t testing.TB, clk *Clock, entries func(node ed25519.PublicKey, witnesses []ed25519.PublicKey) []teamlog.Entry) *Fixture {
	t.Helper()
	f := newKeys(t, clk, 1)
	es := entries(f.Node, f.WitnessKeys())
	dir := t.TempDir()
	skey := make([]byte, 32)
	rand.Read(skey)
	var err error
	if f.Token, f.BootKnock, err = server.Init(dir, skey, clk.Now()); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetStorageKey(skey); err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if _, err := st.AppendLog(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutKnockKeys([]store.KnockKey{{Key: f.BootKnock, Created: clk.Now().Unix(), LogSize: uint64(len(es))}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	t1 := time.Now()
	f.start(dir, skey)
	t2 := time.Now()
	t.Logf("servertest.FromEntries: %d entries stored in %v, server.New (replay) %v",
		len(es), t1.Sub(t0).Round(time.Millisecond), t2.Sub(t1).Round(time.Millisecond))
	f.Tick()                         // the first candidate head
	f.stepTimeout = 30 * time.Minute // a new witness walks the whole log
	f.CoSign()
	f.stepTimeout = 0
	t.Logf("servertest.FromEntries: first head co-signed (a new witness walks the whole log) in %v", time.Since(t2).Round(time.Millisecond))
	return f
}

// newKeys is a Fixture with its node key and n witness keys, not started.
func newKeys(t testing.TB, clk *Clock, n int) *Fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &Fixture{T: t, Clock: clk, Node: pub, nodeKey: priv, wits: map[string]*witness.Witness{}}
	for range n {
		_, wk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.Witnesses = append(f.Witnesses, wk)
	}
	return f
}

// start opens the server on dir (initialised, with storage key skey) and
// serves it on loopback until the test ends.
func (f *Fixture) start(dir string, skey []byte) {
	t := f.T
	t.Helper()
	f.Dir = dir
	s, err := server.New(server.Config{Dir: dir, NodeKey: f.nodeKey, StorageKey: skey, Now: f.Clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.Server = s
	// Every client of a test connects from 127.0.0.1: lift the per-source
	// connection rate limit (the knock and TLS checks are unchanged).
	ln, err := transport.ListenWith("127.0.0.1:0", s.TLSConfig(), knock.NewChecker(s.KnockKeys),
		transport.ListenOptions{SourceRate: 1e6, SourceBurst: 1e6})
	if err != nil {
		t.Fatal(err)
	}
	f.Addr = ln.Addr().String()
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
		for _, w := range f.wits {
			w.Close()
		}
		s.Close()
	})
}

// WitnessKeys returns the witnesses' public keys.
func (f *Fixture) WitnessKeys() []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, len(f.Witnesses))
	for i, k := range f.Witnesses {
		out[i] = k.Public().(ed25519.PublicKey)
	}
	return out
}

// AddWitness makes a new witness key, run by CoSign from now on (for a
// witness-set change naming it), and returns its public key.
func (f *Fixture) AddWitness() ed25519.PublicKey {
	f.T.Helper()
	pub, wk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.T.Fatal(err)
	}
	f.Witnesses = append(f.Witnesses, wk)
	return pub
}

// CoSign runs one round of every witness against the server over the
// network, so the current candidate head is co-signed and published.
// Call it after the genesis is appended.
func (f *Fixture) CoSign() {
	f.T.Helper()
	for _, wk := range f.Witnesses {
		if err := f.step(wk); err != nil {
			f.T.Fatalf("witness: %v", err)
		}
	}
}

func (f *Fixture) step(wk ed25519.PrivateKey) error {
	d := f.stepTimeout
	if d == 0 {
		d = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	info := witness.ServerInfo{Addr: f.Addr, Node: f.Node, Knock: f.Server.KnockKeys()[0]}
	c, err := witness.DialServer(ctx, info, wk)
	if err != nil {
		return err
	}
	defer c.Close()
	id := string(wk.Public().(ed25519.PublicKey))
	w := f.wits[id]
	if w == nil {
		hs, err := heads(c)
		if err != nil {
			return err
		}
		h := hs.Candidate
		if h == nil {
			h = hs.Published
		}
		if h == nil {
			return errors.New("servertest: no head to co-sign")
		}
		if w, err = witness.New(f.T.TempDir(), wk); err != nil {
			return err
		}
		w.Now, w.Logf = f.Clock.Now, f.T.Logf
		if err := w.Pin(h.Head.TeamID, h.Head.GenesisHash); err != nil {
			w.Close()
			return err
		}
		f.wits[id] = w
	}
	if err := w.Step(ctx, c); err != nil && !errors.Is(err, witness.ErrRetired) {
		return err
	}
	return nil
}

func heads(c *transport.Conn) (proto.Heads, error) {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.WriteFrame(proto.TypeGetHead, nil); err != nil {
		return proto.Heads{}, err
	}
	typ, b, err := c.ReadFrame()
	if err != nil {
		return proto.Heads{}, err
	}
	if typ != proto.Resp(proto.TypeGetHead) {
		return proto.Heads{}, errors.New("servertest: get head refused")
	}
	return proto.UnmarshalHeads(b)
}

// Tick runs the server's timers now (knock rotation, head republication).
func (f *Fixture) Tick() { f.Server.Tick() }

// Advance moves the clock by d, runs the timers and has the witnesses
// co-sign a fresh head.
func (f *Fixture) Advance(d time.Duration) {
	f.T.Helper()
	f.Clock.Add(d)
	f.Tick()
	f.CoSign()
}

// SignAlert signs a with the server's node key under proto.DomainAlert,
// as the server's raise does: for tests of a client facing such an alert.
func (f *Fixture) SignAlert(a proto.Alert) []byte {
	return wire.Sign(f.nodeKey, proto.DomainAlert, a.Marshal()).Marshal()
}

// SignHead signs h with the server's node key and every witness key, as
// a server and witnesses that agreed to publish it would: for tests of a
// client facing such a head.
func (f *Fixture) SignHead(h teamlog.TreeHead) teamlog.CoSigned {
	ch := teamlog.CoSigned{Head: h, Server: wire.Sign(f.nodeKey, teamlog.HeadDomain, h.Marshal())}
	for _, wk := range f.Witnesses {
		ch.Witnesses = append(ch.Witnesses, wire.Sign(wk, teamlog.HeadDomain, h.Marshal()))
	}
	return ch
}
