package teamlog

import (
	"fmt"
	"runtime"
	"testing"

	"coffer/internal/team/identity"
)

var benchPubs []identity.Public

// memberAddLog returns a log of genesis, one scope and n member-adds to it,
// built directly (no Apply per step, which would make building as costly as
// the replay under test). Member keys are generated once and cached.
func memberAddLog(tb testing.TB, n int) []Entry {
	tb.Helper()
	for len(benchPubs) < n {
		id, err := identity.New(testTeam)
		if err != nil {
			tb.Fatal(err)
		}
		benchPubs = append(benchPubs, id.Public())
		id.Wipe()
	}
	w := newWorld(tb, 1, 1)
	A, B := w.founders[0], w.founders[1]
	log := []Entry{w.genesisEntry()}
	next := func() Header {
		prev := log[len(log)-1]
		return Header{TeamID: testTeam, Seq: uint64(len(log)), Prev: EntryHash(prev.Kind, prev.Body), Proposer: A.kid()}
	}
	log = append(log, mkEntry(KindScopeCreate, ScopeChange{Header: next(), Scope: "eng"}.Marshal(), A.id.Sign, B.id.Sign))
	for i := 0; i < n; i++ {
		b := MemberAdd{Header: next(), Member: benchPubs[i], Name: fmt.Sprintf("member %d", i), Scope: "eng"}
		log = append(log, mkEntry(KindMemberAdd, b.Marshal(), A.id.Sign, B.id.Sign))
	}
	return log
}

func BenchmarkReplay5000(b *testing.B) {
	log := memberAddLog(b, 5000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Replay(log); err != nil {
			b.Fatal(err)
		}
	}
}

// TestReplayAllocs: replay must be near-linear. Before the fix one replay of
// 5000 member-adds allocated 19.4 GB (every Apply deep-cloned the state).
func TestReplayAllocs(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 5000-entry log")
	}
	const ceiling = 200 << 20
	log := memberAddLog(t, 5000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	st, err := Replay(log)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Members) != 5002 {
		t.Fatalf("members = %d", len(st.Members))
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > ceiling {
		t.Fatalf("replay of 5000 member-adds allocated %d MB, ceiling %d MB", got>>20, ceiling>>20)
	}
}
