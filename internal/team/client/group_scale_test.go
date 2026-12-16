package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server/servertest"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// ---- frames: every frame's size, both ways, and each request's round trip ----

type frameStats struct {
	mu        sync.Mutex
	maxSent   int
	maxRecv   int
	overSent  []string // frames over MaxFrame
	overRecv  []string
	sent      map[uint16]int
	roundTrip map[uint16][]time.Duration
}

func newFrameStats() *frameStats {
	return &frameStats{sent: map[uint16]int{}, roundTrip: map[uint16][]time.Duration{}}
}

// reset forgets the counts and round trips (not the size maxima).
func (f *frameStats) reset() {
	f.mu.Lock()
	f.sent, f.roundTrip = map[uint16]int{}, map[uint16][]time.Duration{}
	f.mu.Unlock()
}

func (f *frameStats) count(typ uint16) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent[typ]
}

func (f *frameStats) trips(typ uint16) []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.roundTrip[typ])
}

type statConn struct {
	Conn
	f    *frameStats
	last uint16
	at   time.Time
}

func (c *statConn) WriteFrame(typ uint16, b []byte) error {
	c.f.mu.Lock()
	c.f.sent[typ]++
	c.f.maxSent = max(c.f.maxSent, len(b))
	if len(b) > proto.MaxFrame {
		c.f.overSent = append(c.f.overSent, fmt.Sprintf("type %d: %d bytes", typ, len(b)))
	}
	c.f.mu.Unlock()
	c.last, c.at = typ, time.Now()
	return c.Conn.WriteFrame(typ, b)
}

func (c *statConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	c.f.mu.Lock()
	c.f.maxRecv = max(c.f.maxRecv, len(b))
	if len(b) > proto.MaxFrame {
		c.f.overRecv = append(c.f.overRecv, fmt.Sprintf("answer to type %d: %d bytes", c.last, len(b)))
	}
	if !c.at.IsZero() {
		c.f.roundTrip[c.last] = append(c.f.roundTrip[c.last], time.Since(c.at))
	}
	c.f.mu.Unlock()
	return typ, b, err
}

// spread is min / median / max / sum of ds.
func spread(ds []time.Duration) string {
	if len(ds) == 0 {
		return "none"
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	r := func(d time.Duration) time.Duration { return d.Round(100 * time.Microsecond) }
	return fmt.Sprintf("%d: min %v, median %v, max %v, total %v", len(s), r(s[0]), r(s[len(s)/2]), r(s[len(s)-1]), r(sum))
}

// ---- the log, built by hand (R43 gates each admission: no invites) ----

// logBuilder appends signed entries to a log: Seq and Prev from the
// entries so far (no teamlog.Apply per entry, whose state clone makes a
// 10 000-member log quadratic); Replay checks the result once.
type logBuilder struct {
	tm      *team
	entries []teamlog.Entry
	last    [32]byte
}

// add appends the entry of kind that build makes, proposed by the first
// signer and signed by every signer (sorted by key id).
func (lb *logBuilder) add(kind teamlog.Kind, build func(h teamlog.Header) []byte, signers ...string) {
	h := teamlog.Header{TeamID: lb.tm.teamID, Seq: uint64(len(lb.entries)), Prev: lb.last, Proposer: lb.tm.kid(signers[0])}
	if kind == teamlog.KindGenesis {
		h.Seq, h.Prev = 0, [32]byte{}
	}
	body := build(h)
	e := teamlog.Entry{Kind: kind, Body: body}
	for _, n := range signers {
		e.Sigs = append(e.Sigs, wire.Sign(lb.tm.ids[n].Sign, kind.Domain(), body))
	}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	lb.entries = append(lb.entries, e)
	lb.last = teamlog.EntryHash(kind, body)
}

// bigTeam is a team on a server started from a log built by hand: the
// founders alice and bob, scope ops with dave as its third admin and the
// standard policy at k = 2, n members u00000… of ops, and the group
// oncall (testGroup) of all of them, added in batches of batch. Its
// clients record every frame in stats.
func bigTeam(t *testing.T, n, batch int, stats *frameStats) (*team, []string) {
	t.Helper()
	tm := &team{t: t, ids: map[string]*identity.Identity{}, pubs: map[string]identity.Public{}, cl: map[string]*Client{}}
	rand.Read(tm.teamID[:])
	t0 := time.Now()
	for _, name := range []string{"alice", "bob", "dave"} {
		tm.newID(name)
	}
	names := make([]string, n)
	for i := range n {
		names[i] = fmt.Sprintf("u%05d", i)
		tm.newID(names[i])
	}
	t.Logf("%d identities made in %v", n+3, time.Since(t0).Round(time.Millisecond))

	clk := servertest.NewClock()
	var st *teamlog.State
	tm.f = servertest.FromEntries(t, clk, func(node ed25519.PublicKey, wits []ed25519.PublicKey) []teamlog.Entry {
		t1 := time.Now()
		lb := &logBuilder{tm: tm}
		ab := []string{"alice", "bob"}
		lb.add(teamlog.KindGenesis, func(h teamlog.Header) []byte {
			return teamlog.Genesis{Header: h, Name: "acme",
				Founders:  [2]teamlog.Founder{{Public: tm.pubs["alice"], Name: "alice"}, {Public: tm.pubs["bob"], Name: "bob"}},
				Nodes:     []teamlog.Node{{Key: node, Role: teamlog.RoleLog, Addr: "127.0.0.1:1"}},
				Witnesses: wits, Quorum: 1, KnockPort: 1, Created: clk.Now().Unix()}.Marshal()
		}, ab...)
		lb.add(teamlog.KindScopeCreate, func(h teamlog.Header) []byte {
			return teamlog.ScopeChange{Header: h, Scope: "ops"}.Marshal()
		}, ab...)
		memberAdd := func(name string) {
			lb.add(teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
				return teamlog.MemberAdd{Header: h, Member: tm.pubs[name], Name: name, Scope: "ops"}.Marshal()
			}, ab...)
		}
		memberAdd("dave")
		lb.add(teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
			return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: tm.kid("dave")}.Marshal()
		}, ab...)
		lb.add(teamlog.KindPolicySet, func(h teamlog.Header) []byte {
			return teamlog.PolicySet{Header: h, Scope: "ops", Tier: teamlog.TierStandard, K: 2}.Marshal()
		}, ab...)
		for _, name := range names {
			memberAdd(name)
		}
		lb.add(teamlog.KindGroupCreate, func(h teamlog.Header) []byte {
			return teamlog.GroupCreate{Header: h, GroupID: testGroup, Scope: "ops", Name: "oncall"}.Marshal()
		}, ab...)
		ids := tm.kids(names...)
		slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		for len(ids) > 0 {
			m := min(batch, len(ids))
			add := ids[:m:m]
			lb.add(teamlog.KindGroupMembers, func(h teamlog.Header) []byte {
				return teamlog.GroupMembers{Header: h, GroupID: testGroup, Add: add}.Marshal()
			}, ab...)
			ids = ids[m:]
		}
		t2 := time.Now()
		var err error
		if st, err = teamlog.Replay(lb.entries); err != nil {
			t.Fatalf("replay of the built log: %v", err)
		}
		t.Logf("log of %d entries built in %v, teamlog.Replay %v", len(lb.entries), t2.Sub(t1).Round(time.Millisecond),
			time.Since(t2).Round(time.Millisecond))
		tm.genesis = teamlog.EntryHash(teamlog.KindGenesis, lb.entries[0].Body)
		return lb.entries
	})
	if g, ok := st.Group(testGroup); !ok || len(g.Members) != n || g.Rekey != 0 || len(st.Members) != n+3 ||
		st.Policy("ops", teamlog.TierStandard).K != 2 || len(st.ScopeAdmins("ops")) != 3 {
		t.Fatalf("the built state: group %v (%d members), %d team members", ok, len(g.Members), len(st.Members))
	}
	tm.dial = func(ctx context.Context, addr string, signer crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, signer, node, knock)
		if err != nil {
			return nil, err
		}
		return &statConn{Conn: c, f: stats}, nil
	}
	return tm, names
}

// longCtx is a context for one call over the whole large log.
func longCtx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	t.Cleanup(cancel)
	return c
}

// firstSync makes name's client and syncs it over the whole log, timed.
func (tm *team) firstSync(name string) time.Duration {
	tm.t.Helper()
	c := tm.client(name)
	t0 := time.Now()
	r, err := c.Sync(longCtx(tm.t))
	if err != nil {
		tm.t.Fatalf("%s first sync: %v", name, err)
	}
	d := time.Since(t0)
	if err := c.Ack(longCtx(tm.t), r.Next); err != nil {
		tm.t.Fatalf("%s ack: %v", name, err)
	}
	return d
}

// groupStoreBytes is the size of the server's group key files (keys,
// wraps, complete marks) and of every re-wrap file.
func groupStoreBytes(t *testing.T, dir string) (groups, rewraps int64) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case strings.HasPrefix(rel, "groups"+string(filepath.Separator)):
			groups += info.Size()
		case strings.HasPrefix(filepath.Base(p), "rw-"):
			rewraps += info.Size()
		}
		return nil
	})
	return groups, rewraps
}

// reopenStore times store.Open (which reads every stored wrap batch, P3-13)
// on a copy of the running server's directory (its lock file left out).
func reopenStore(t *testing.T, dir string) {
	t.Helper()
	cp := t.TempDir()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(cp, rel), 0o700)
		}
		if rel == "store.lock" {
			return nil // the lock
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(cp, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	st, err := store.Open(cp)
	if err != nil {
		t.Fatalf("store.Open of the copy: %v", err)
	}
	d := time.Since(t0)
	n := len(st.GroupKeys())
	st.Close()
	t.Logf("store.Open after the re-key (reads every wrap batch): %v, %d group keys", d.Round(time.Millisecond), n)
}

// rekeyTenThousandRan: TestRekeyTenThousand ran in this binary.
var rekeyTenThousandRan atomic.Bool

// TestRekeyTenThousand (spec §19, P3-13; skipped under -short): a group of
// 10 000 members, built in 10 GroupMembers entries of a log written by
// hand (no invites), 5 live grants at k = 2, one removal. The re-key job
// of the generator completes; every frame either way is at most MaxFrame,
// the re-key's wrap uploads are at most 40 frames, and a sampled member
// opens a grant through the re-wraps. The timings it logs are the
// evidence row of the scale claim.
//
// It runs once per test binary (-count=3 repeats nothing for a
// deterministic run of about 3.5 minutes) and, under -race, on Linux only:
// on macOS CI it alone would take most of the job's time limit, and Linux
// CI races it on every run.
func TestRekeyTenThousand(t *testing.T) {
	if testing.Short() {
		t.Skip("10 000-member re-key: skipped under -short")
	}
	if raceEnabled && runtime.GOOS != "linux" {
		t.Skip("10 000-member re-key: under -race it runs on Linux only")
	}
	if !rekeyTenThousandRan.CompareAndSwap(false, true) {
		t.Skip("10 000-member re-key: already ran in this test binary")
	}
	const members, grants = 10_000, 5
	start := time.Now()
	stats := newFrameStats()
	tm, names := bigTeam(t, members, 1000, stats)
	t.Logf("setup (identities, log, server, first head) %v", time.Since(start).Round(time.Millisecond))

	gen, sampled, removed := names[0], names[1+members/2], names[members-1]
	for _, n := range []string{"alice", "bob", gen, sampled} {
		t.Logf("%s's first sync over the whole log: %v", n, tm.firstSync(n).Round(time.Millisecond))
	}

	// Key 0: gen's key job wraps it to every member.
	t0 := time.Now()
	r, err := tm.cl[gen].GroupJobs(longCtx(t))
	if err != nil || len(r.Keys) != 1 || r.Keys[0].Rekey != 0 || r.Keys[0].Wrapped != members {
		t.Fatalf("key 0: %+v %v", r, err)
	}
	t.Logf("key 0 (%d wraps, %d wrap frames): %v; wrap round trips %s", members, stats.count(proto.TypePutGroupWraps),
		time.Since(t0).Round(time.Millisecond), spread(stats.trips(proto.TypePutGroupWraps)))

	// Five items at k = 2 (alice, bob and dave hold shares), each granted to
	// the group for gen's request by alice and bob.
	var itemIDs [grants][16]byte
	for i := range grants {
		itemIDs[i] = tm.put(items.TierStandard, fmt.Sprintf("s3cret-%d", i))
		rid := tm.groupAsk(gen, itemIDs[i])
		pa := tm.prepare("alice", rid)
		tm.approve("alice", pa, 0)
		pb := tm.prepare("bob", rid)
		if pb.Pending == nil {
			t.Fatalf("grant %d: bob sees no pending grant", i)
		}
		app := tm.approve("bob", pb, 0)
		if app.Group != testGroup || app.GroupRekey != 0 || app.K != 2 {
			t.Fatalf("grant %d: %+v", i, app)
		}
	}
	tm.sync(gen)
	if ids := tm.idsOf(gen); len(ids) != grants {
		t.Fatalf("gen holds %d grants", len(ids))
	}

	// One removal: rekey 1.
	tm.groupChange(false, nil, []string{removed})
	tm.sync(gen)
	if g, _ := tm.cl[gen].State().Group(testGroup); g.Rekey != 1 || len(g.Members) != members-1 {
		t.Fatalf("after the removal: rekey %d, %d members", g.Rekey, len(g.Members))
	}

	g0, rw0 := groupStoreBytes(t, tm.f.Dir)
	stats.reset()
	t0 = time.Now()
	r, err = tm.cl[gen].GroupJobs(longCtx(t))
	rekeyWall := time.Since(t0)
	if err != nil || len(r.Keys) != 1 {
		t.Fatalf("the re-key: %+v %v", r, err)
	}
	if k := r.Keys[0]; k.Rekey != 1 || k.Wrapped != members-1 || k.Rewrapped != grants {
		t.Fatalf("the re-key: %+v", k)
	}
	wrapFrames := stats.count(proto.TypePutGroupWraps)
	trips := stats.trips(proto.TypePutGroupWraps)
	t.Logf("RE-KEY of %d members, %d grants: wall %v; %d wrap frames (round trips %s; last, the completion check, %v); "+
		"re-wrap uploads %d (%s); GetGrant %d, GetVersion %d, GroupGrants %d",
		members-1, grants, rekeyWall.Round(time.Millisecond), wrapFrames, spread(trips), trips[len(trips)-1].Round(100*time.Microsecond),
		stats.count(proto.TypePutRewraps), spread(stats.trips(proto.TypePutRewraps)),
		stats.count(proto.TypeGetGrant), stats.count(proto.TypeGetVersion), stats.count(proto.TypeGroupGrants))
	if wrapFrames > 40 {
		t.Fatalf("%d wrap frames for %d members, want at most 40", wrapFrames, members-1)
	}
	g1, rw1 := groupStoreBytes(t, tm.f.Dir)
	t.Logf("server group files: %d bytes before the re-key, %d after (older rekey dropped); re-wrap files %d -> %d bytes", g0, g1, rw0, rw1)
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 {
		t.Fatalf("the latest complete key: %+v %v", k, err)
	}
	reopenStore(t, tm.f.Dir)

	// The sampled member opens a grant through the re-wraps.
	tm.sync(sampled)
	if ids := tm.idsOf(sampled); len(ids) != grants {
		t.Fatalf("%s holds %d grants", sampled, len(ids))
	}
	tp := tm.tap(sampled)
	rewraps := -1
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGrant {
			if v, err := proto.UnmarshalGrantView(body); err == nil {
				rewraps = len(v.Rewraps)
				if v.RewrapRekey != 1 {
					rewraps = -100
				}
			}
		}
		return typ, body
	})
	t0 = time.Now()
	tm.use(sampled, itemIDs[2], "s3cret-2")
	t.Logf("%s's first use through the re-wraps: %v", sampled, time.Since(t0).Round(time.Millisecond))
	if rewraps != 2 {
		t.Fatalf("the sampled use saw %d re-wraps at rekey 1", rewraps)
	}

	stats.mu.Lock()
	defer stats.mu.Unlock()
	if len(stats.overSent) > 0 || len(stats.overRecv) > 0 {
		t.Fatalf("frames over MaxFrame: sent %v, received %v", stats.overSent, stats.overRecv)
	}
	t.Logf("largest frame sent %d bytes, received %d bytes (MaxFrame %d); whole test %v",
		stats.maxSent, stats.maxRecv, proto.MaxFrame, time.Since(start).Round(time.Millisecond))
}
