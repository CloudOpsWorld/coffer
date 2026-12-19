package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
)

// TestFlagsAddReload: AddFlags writes one file per batch; Flags returns
// each flag once (a repeat merged, with its latest time), in order, and
// the same after a reopen; a flag that does not encode is refused before
// anything is written.
func TestFlagsAddReload(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	a := chain.Flag{Item: [16]byte{2}, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	b := chain.Flag{Item: [16]byte{1}, V: 3, Scope: "ops", Reason: chain.FlagGroupGrant, Member: [32]byte{5}, Time: 100}
	c := chain.Flag{Item: [16]byte{1}, V: 1, Scope: "db", Reason: chain.FlagAdminK1, Member: [32]byte{6}, Time: 100}
	if err := s.AddFlags([]chain.Flag{a, b}, 0); err != nil {
		t.Fatal(err)
	}
	a2 := a
	a2.Time = 200 // the same flag, later
	if err := s.AddFlags([]chain.Flag{c, a2}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFlags(nil, 0); err != nil {
		t.Fatal(err)
	}
	bad := a
	bad.Reason = 9
	if err := s.AddFlags([]chain.Flag{b, bad}, 0); err == nil {
		t.Fatal("a flag with an unknown reason was stored")
	}
	want := []chain.Flag{c, b, a2} // by scope, item, version, member, reason
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
	if ns, _ := names(filepath.Join(dir, "flags")); len(ns) != 2 {
		t.Fatalf("%d flags files, want one per batch (2)", len(ns))
	}
	got := s.Flags()
	got[0].V = 99 // a copy
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen: %+v, want %+v", got, want)
	}
	if err := s.AddFlags([]chain.Flag{a}, 0); err != nil {
		t.Fatal(err)
	}
	if ns, _ := names(filepath.Join(dir, "flags")); len(ns) != 3 {
		t.Fatalf("%d flags files after reopen and a batch, want 3 (no file overwritten)", len(ns))
	}
	// A flags file that does not decode is corrupt: Open refuses.
	s.Close()
	if err := os.WriteFile(filepath.Join(dir, "flags", num(3)), []byte{0, 0, 0, 1, 9}, 0o600); err != nil {
		t.Fatal(err)
	}
	if s2, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		if s2 != nil {
			s2.Close()
		}
		t.Fatalf("a corrupt flags file: %v, want ErrCorrupt", err)
	}
	if err := os.Remove(filepath.Join(dir, "flags", num(3))); err != nil {
		t.Fatal(err)
	}
	open(t, dir, nil).Close()
}

// TestCompleteGrantsNeverDropped (P6-16): a complete grant's releases stay
// readable whatever happens to the grant: revoked, its group's keys
// dropped (the group deleted), its scope deleted (the server's sweep), or
// a drop attempted (refused, ErrComplete); a pending grant is still
// dropped.
func TestCompleteGrantsNeverDropped(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	id := groupGrant(t, s, 1, 0, true)
	pending := groupGrant(t, s, 2, 0, false)
	now := time.Unix(1_800_000_000, 0)
	if err := s.RecordRelease(id, [32]byte{5}, 1, now); err != nil {
		t.Fatal(err)
	}
	want := []Release{{Member: [32]byte{5}, V: 1, Time: now.Unix()}}
	check := func(when string) {
		t.Helper()
		if rs, err := s.Releases(id); err != nil || !reflect.DeepEqual(rs, want) {
			t.Fatalf("%s: releases %+v %v, want %+v", when, rs, err, want)
		}
	}
	if _, err := s.Revoke(id); err != nil {
		t.Fatal(err)
	}
	check("revoked")
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatal(err)
	}
	check("group dropped")
	if err := s.DropGrant(id); !errors.Is(err, ErrComplete) {
		t.Fatalf("drop of a complete grant: %v, want ErrComplete", err)
	}
	check("drop refused")
	if err := s.DropGrant(pending); err != nil {
		t.Fatalf("drop of a pending grant: %v", err)
	}
	s.Close()
	s = open(t, dir, nil)
	check("reopened")

	// The scope deleted (review minor 4): the server's sweep of a group
	// whose scope is gone (tickGroups) drops the scope's pending grants,
	// each by DropGrant, then the group's keys (DropGroup); a complete
	// grant of the scope, unrevoked, keeps its releases and its index,
	// and a drop of it is refused.
	live := groupGrant(t, s, 3, 0, true)
	pend := groupGrant(t, s, 4, 0, false)
	if err := s.RecordRelease(live, [32]byte{6}, 1, now); err != nil {
		t.Fatal(err)
	}
	for _, g := range s.PendingGrants() {
		if g.Group == testGroup {
			if err := s.DropGrant(g.ID); err != nil {
				t.Fatalf("drop of the scope's pending grant: %v", err)
			}
		}
	}
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatal(err)
	}
	if err := s.DropGrant(live); !errors.Is(err, ErrComplete) {
		t.Fatalf("drop of the deleted scope's complete grant: %v, want ErrComplete", err)
	}
	checkLive := func(when string) {
		t.Helper()
		rs, err := s.Releases(live)
		if err != nil || len(rs) != 1 || rs[0].Member != [32]byte{6} {
			t.Fatalf("%s: the deleted scope's grant's releases %+v %v", when, rs, err)
		}
		if g, err := s.Grant(live); err != nil || !g.Complete {
			t.Fatalf("%s: the deleted scope's grant %+v %v", when, g, err)
		}
		if _, err := s.Grant(pend); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: the pending grant: %v", when, err)
		}
	}
	checkLive("scope deleted")
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	checkLive("scope deleted, reopened")
}

// TestFlagPage (P6-16, review I1/I2): FlagPage lists the open flags (all:
// every flag) of the scopes asked, strictly after a key, each with its
// item's current version; a version written resolves its item's older
// flags at once (gone from the open list, kept in all), also across a
// reopen; a page visits at most the page and one more flag, however many
// are held.
func TestFlagPage(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	var fs []chain.Flag
	for i := range 5000 {
		fs = append(fs, chain.Flag{Item: [16]byte{0xa0, byte(i >> 8), byte(i)}, V: 1, Scope: "ops", Reason: chain.FlagReleased,
			Member: [32]byte{5}, Time: 100})
	}
	mine := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	fs = append(fs, mine)
	if err := s.AddFlags(fs, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutVersion(version(1, []byte("w1")), 0); err != nil {
		t.Fatal(err)
	}
	if p, more := s.FlagPage([]string{"db"}, nil, false, 10); len(p) != 1 || more || p[0].Flag != mine || p[0].Current != 1 || p[0].Resolved() {
		t.Fatalf("db before v2: %+v %v", p, more)
	}
	if err := s.PutVersion(version(2, []byte("w2")), 1); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		if p, more := s.FlagPage([]string{"db"}, nil, false, 10); len(p) != 0 || more {
			t.Fatalf("%s: db open: %+v %v", when, p, more)
		}
		if p, _ := s.FlagPage([]string{"db"}, nil, true, 10); len(p) != 1 || p[0].Current != 2 || !p[0].Resolved() {
			t.Fatalf("%s: db all: %+v", when, p)
		}
		if p, more := s.FlagPage(nil, nil, false, 10); len(p) != 10 || !more || p[0].Scope != "ops" {
			t.Fatalf("%s: every scope: %d %v", when, len(p), more)
		}
	}
	check("after v2")
	// Paging by key: each page resumes after the last flag, visiting at
	// most the page and one more.
	var got []proto.FlagView
	var after *chain.Flag
	for {
		before := s.flagSteps
		p, more := s.FlagPage([]string{"ops", "db"}, after, true, 1000)
		if steps := s.flagSteps - before; steps > len(p)+1 {
			t.Fatalf("a page of %d visited %d flags", len(p), steps)
		}
		got = append(got, p...)
		if !more {
			break
		}
		after = &p[len(p)-1].Flag
	}
	if len(got) != 5001 || got[0].Flag != mine {
		t.Fatalf("%d flags listed", len(got))
	}
	for i := 1; i < len(got); i++ {
		if chain.CompareFlags(got[i-1].Flag, got[i].Flag) >= 0 {
			t.Fatalf("out of order at %d", i)
		}
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	check("reopened")
}

// TestPruneFlags (review I2): PruneFlags deletes the resolved flags older
// than its bound, and only those (an open old flag, a resolved recent one
// stay), rewrites the flags files (the old ones gone) and is the same
// after a reopen; with nothing to prune it writes nothing.
func TestPruneFlags(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	oldDone := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	newDone := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagGroupGrant, Member: [32]byte{6}, Time: 500}
	oldOpen := chain.Flag{Item: [16]byte{9}, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	if err := s.AddFlags([]chain.Flag{oldDone, oldOpen}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFlags([]chain.Flag{newDone}, 0); err != nil {
		t.Fatal(err)
	}
	written := func([16]byte, uint64) (int64, bool) { return 200, true } // the resolving version's time
	if n, err := s.PruneFlags(300, 0, written); err != nil || n != 0 {
		t.Fatalf("nothing resolved: %d %v", n, err)
	}
	for v := uint64(1); v <= 2; v++ {
		if err := s.PutVersion(version(v, []byte("w")), v-1); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.PruneFlags(300, 0, written); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	want := []chain.Flag{oldOpen, newDone} // by item
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after the prune: %+v", got)
	}
	if ns, _ := names(filepath.Join(dir, "flags")); len(ns) != 1 || ns[0] != num(2) {
		t.Fatalf("flags files %v, want one rewritten", ns)
	}
	if p, _ := s.FlagPage(nil, nil, true, 10); len(p) != 2 {
		t.Fatalf("all after the prune: %+v", p)
	}
	if n, err := s.PruneFlags(300, 0, written); err != nil || n != 0 {
		t.Fatalf("again: %d %v", n, err)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("reopened: %+v", got)
	}
}

// TestPruneFlagsFromResolution (Task 10 review minor): a resolved flag's
// age runs from its resolution (the time its item's next version was
// written), not from its release: a release long past, resolved within
// the window, is kept until the resolution leaves it; a flag whose
// resolving version's time is not known is kept; one resolved before the
// flag's own time runs from that time.
func TestPruneFlagsFromResolution(t *testing.T) {
	s := open(t, t.TempDir(), key32(t))
	defer s.Close()
	old := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	other := chain.Flag{Item: [16]byte{9}, V: 1, Scope: "db", Reason: chain.FlagAdminK1, Member: [32]byte{5}, Time: 700}
	if err := s.AddFlags([]chain.Flag{old, other}, 0); err != nil {
		t.Fatal(err)
	}
	for _, item := range [][16]byte{testItem, other.Item} {
		for v := uint64(1); v <= 2; v++ {
			ver := version(v, []byte("w"))
			ver.ItemID = item
			if err := s.PutVersion(ver, v-1); err != nil {
				t.Fatal(err)
			}
		}
	}
	at := map[[16]byte]int64{testItem: 500, other.Item: 200} // when each v2 was written
	known := true
	written := func(item [16]byte, v uint64) (int64, bool) {
		if v != 2 {
			t.Fatalf("asked for v%d", v)
		}
		return at[item], known
	}
	if n, err := s.PruneFlags(300, 0, written); err != nil || n != 0 {
		t.Fatalf("resolved at 500, released at 100, pruned before 300: %d %v", n, err)
	}
	known = false
	if n, err := s.PruneFlags(1000, 0, written); err != nil || n != 0 {
		t.Fatalf("resolution time unknown: %d %v", n, err)
	}
	known = true
	if n, err := s.PruneFlags(600, 0, written); err != nil || n != 1 {
		t.Fatalf("before 600: %d %v", n, err)
	}
	if got := s.Flags(); !reflect.DeepEqual(got, []chain.Flag{other}) {
		t.Fatalf("resolved at 200, flagged at 700, kept before 600: %+v", got)
	}
	if n, err := s.PruneFlags(701, 0, written); err != nil || n != 1 || len(s.Flags()) != 0 {
		t.Fatalf("before 701: %d %v", n, err)
	}
}

// TestPruneFlagsMadeAndUnknown (Minors 7, 8): a flag ages from the latest
// of its Time, the time it was stored (kept in its file across a reopen
// and a prune's rewrite) and its resolution: a release flag stored at a
// removal long after its version was superseded is kept a window from
// the removal. A flag whose resolving version's time is not known is
// pruned once its Time and stored time are before the second bound.
func TestPruneFlagsMadeAndUnknown(t *testing.T) {
	dir, k := t.TempDir(), key32(t)
	s := open(t, dir, k)
	late := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	lost := chain.Flag{Item: [16]byte{9}, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	if err := s.AddFlags([]chain.Flag{late}, 900); err != nil { // stored at a removal at 900
		t.Fatal(err)
	}
	if err := s.AddFlags([]chain.Flag{lost}, 150); err != nil {
		t.Fatal(err)
	}
	for _, item := range [][16]byte{testItem, lost.Item} {
		for v := uint64(1); v <= 2; v++ {
			ver := version(v, []byte("w"))
			ver.ItemID = item
			if err := s.PutVersion(ver, v-1); err != nil {
				t.Fatal(err)
			}
		}
	}
	written := func(item [16]byte, v uint64) (int64, bool) {
		if item == lost.Item {
			return 0, false // its v2 has no record
		}
		return 200, true
	}
	if n, err := s.PruneFlags(800, 0, written); err != nil || n != 0 {
		t.Fatalf("stored at 900, pruned before 800: %d %v", n, err)
	}
	s.Close()
	s = open(t, dir, k) // the stored times are in the files
	defer s.Close()
	if n, err := s.PruneFlags(800, 140, written); err != nil || n != 0 {
		t.Fatalf("after a reopen, before 800 (unknown before 140): %d %v", n, err)
	}
	if n, err := s.PruneFlags(800, 151, written); err != nil || n != 1 || !reflect.DeepEqual(s.Flags(), []chain.Flag{late}) {
		t.Fatalf("unknown resolution, stored at 150, before 151: %d %v %+v", n, err, s.Flags())
	}
	if n, err := s.PruneFlags(901, 0, written); err != nil || n != 1 {
		t.Fatalf("before 901: %d %v", n, err)
	}
}

// TestPruneFlagsWriteOutsideLock (final review M1): a planned prune
// writes its files without the store's lock: while its write is held,
// other store calls (a rotation page, a flag added, a version written)
// complete. A flag the plan prunes that is stored again meanwhile (even
// with the same times) stays, and both the kept flags and that one survive a reopen.
func TestPruneFlagsWriteOutsideLock(t *testing.T) {
	dir := t.TempDir()
	k := key32(t)
	s := open(t, dir, k)
	done := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	again := chain.Flag{Item: testItem, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{7}, Time: 100}
	open1 := chain.Flag{Item: [16]byte{9}, V: 1, Scope: "db", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	if err := s.AddFlags([]chain.Flag{done, again, open1}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutVersion(version(1, []byte("w")), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutVersion(version(2, []byte("w")), 1); err != nil {
		t.Fatal(err)
	}
	written := func([16]byte, uint64) (int64, bool) { return 200, true }
	p := s.PlanFlagPrune(300, 0, written)
	if p == nil {
		t.Fatal("nothing planned")
	}
	if s.PlanFlagPrune(300, 0, written) != nil {
		t.Fatal("a second prune planned while one is not finished")
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var held atomic.Bool
	testHook = func(pt string, _ *os.File, tmp string) error {
		if pt == pointTemp && filepath.Base(filepath.Dir(tmp)) == "flags" && held.CompareAndSwap(false, true) {
			entered <- struct{}{}
			<-release
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	type res struct {
		n   int
		err error
	}
	fin := make(chan res, 1)
	go func() { n, err := p.Finish(); fin <- res{n, err} }()
	<-entered
	within(t, "the store", release, func() {
		if pg, _ := s.FlagPage(nil, nil, true, 10); len(pg) != 3 {
			t.Errorf("page while the prune writes: %+v", pg)
		}
		if err := s.AddFlags([]chain.Flag{again}, 0); err != nil { // stored again, its times the same
			t.Error(err)
		}
		if err := s.PutVersion(version(3, []byte("w")), 2); err != nil {
			t.Error(err)
		}
	})
	close(release)
	if r := <-fin; r.err != nil || r.n != 1 {
		t.Fatalf("finish: %d %v", r.n, r.err)
	}
	want := []chain.Flag{open1, again} // by item
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after the prune: %+v", got)
	}
	s.Close()
	s = open(t, dir, k)
	defer s.Close()
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("reopened: %+v", got)
	}
}
