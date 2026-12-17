package flagset

import (
	"math/rand/v2"
	"slices"
	"testing"

	"coffer/internal/team/chain"
)

func flag(scope string, item byte, v uint64, member byte) chain.Flag {
	f := chain.Flag{Scope: scope, V: v, Reason: chain.FlagReleased, Time: int64(v)}
	f.Item[0], f.Member[0] = item, member
	return f
}

// TestSetMatchesSorted: random puts, replacements and deletes leave the
// set equal to a sorted slice of the same keys, its blocks bounded, and
// Ascend from any key resumes strictly after it.
func TestSetMatchesSorted(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var s Set
	ref := map[chain.Flag]chain.Flag{} // key (Time 0) → flag
	keyOf := func(f chain.Flag) chain.Flag { f.Time = 0; return f }
	scopes := []string{"a", "b", "ops"}
	for range 20000 {
		f := flag(scopes[r.IntN(3)], byte(r.IntN(40)), uint64(r.IntN(30)), byte(r.IntN(8)))
		f.Time = r.Int64N(1000)
		if r.IntN(4) == 0 {
			_, had := ref[keyOf(f)]
			if s.Delete(f) != had {
				t.Fatal("delete disagrees")
			}
			delete(ref, keyOf(f))
			continue
		}
		s.Put(f)
		ref[keyOf(f)] = f
	}
	want := make([]chain.Flag, 0, len(ref))
	for _, f := range ref {
		want = append(want, f)
	}
	slices.SortFunc(want, chain.CompareFlags)
	var got []chain.Flag
	s.Ascend(nil, func(f chain.Flag) bool { got = append(got, f); return true })
	if !slices.Equal(got, want) || s.Len() != len(want) {
		t.Fatalf("set holds %d flags, want %d", len(got), len(want))
	}
	for _, blk := range s.blocks {
		if len(blk) == 0 || len(blk) > 2*blockMax {
			t.Fatalf("block of %d", len(blk))
		}
	}
	for i := 0; i < len(want); i += 97 {
		var next []chain.Flag
		s.Ascend(&want[i], func(f chain.Flag) bool { next = append(next, f); return len(next) < 3 })
		if !slices.Equal(next, want[i+1:min(i+4, len(want))]) {
			t.Fatalf("ascend after %d", i)
		}
		if g, ok := s.Get(keyOf(want[i])); !ok || g != want[i] {
			t.Fatalf("get %d", i)
		}
	}
	// A key not held: Ascend starts at the next one.
	k := want[10]
	k.Reason = 0
	var first chain.Flag
	s.Ascend(&k, func(f chain.Flag) bool { first = f; return false })
	if first != want[10] {
		t.Fatal("ascend after a key not held")
	}
}

// TestPageBounded: a page visits at most the page and one more flag
// (plus those keep refuses), whatever the set's size; scopes are taken in
// order, from the cursor's scope on; more is set only when a flag
// follows.
func TestPageBounded(t *testing.T) {
	by := map[string]*Set{"a": {}, "b": {}, "c": {}}
	var all []chain.Flag
	for _, sc := range []string{"a", "b", "c"} {
		for i := range 5000 {
			f := flag(sc, byte(i), uint64(i), byte(i>>8))
			by[sc].Put(f)
			all = append(all, f)
		}
	}
	slices.SortFunc(all, chain.CompareFlags)
	var got []chain.Flag
	var after *chain.Flag
	pages := 0
	for {
		steps := 0
		p, more := Page(by, nil, after, 1000, nil, &steps)
		if steps > len(p)+1 {
			t.Fatalf("page %d visited %d flags for %d", pages, steps, len(p))
		}
		got = append(got, p...)
		pages++
		if !more {
			break
		}
		after = &p[len(p)-1]
	}
	if !slices.Equal(got, all) || pages != 15 {
		t.Fatalf("%d flags in %d pages, want %d", len(got), pages, len(all))
	}
	p, more := Page(by, []string{"c", "zz"}, nil, 10, func(f chain.Flag) bool { return f.V%2 == 1 }, nil)
	if len(p) != 10 || !more || p[0].Scope != "c" || p[0].V != 1 {
		t.Fatalf("filtered page %+v %v", p, more)
	}
	if p, more := Page(by, []string{"a"}, &all[len(all)-1], 10, nil, nil); len(p) != 0 || more {
		t.Fatal("after the last flag")
	}
}

// checkBlocks fails when a block is empty or past 2·blockMax, or, with
// more than one block, below blockMin.
func checkBlocks(t *testing.T, s *Set, when string) {
	t.Helper()
	n := 0
	for _, blk := range s.blocks {
		n += len(blk)
		if len(blk) == 0 || len(blk) > 2*blockMax || len(s.blocks) > 1 && len(blk) < blockMin {
			t.Fatalf("%s: a block of %d among %d", when, len(blk), len(s.blocks))
		}
	}
	if n != s.n {
		t.Fatalf("%s: blocks hold %d, Len %d", when, n, s.n)
	}
}

// TestSetBlocksMerge (Task 10 review minor): blocks merge as the set
// shrinks: deleting most flags, in random order, leaves every block at
// least blockMin (with more than one block), the order intact, and the
// blocks as few as the flags left need.
func TestSetBlocksMerge(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	var s Set
	var all []chain.Flag
	for i := range 20000 {
		f := flag("ops", byte(i), uint64(i), byte(i>>8))
		s.Put(f)
		all = append(all, f)
	}
	checkBlocks(t, &s, "full")
	r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	for i, f := range all[:19500] {
		if !s.Delete(f) {
			t.Fatalf("delete %d", i)
		}
		if i%101 == 0 {
			checkBlocks(t, &s, "deleting")
		}
	}
	checkBlocks(t, &s, "shrunk")
	if len(s.blocks) > s.n/blockMin+1 {
		t.Fatalf("%d blocks for %d flags", len(s.blocks), s.n)
	}
	want := slices.Clone(all[19500:])
	slices.SortFunc(want, chain.CompareFlags)
	var got []chain.Flag
	s.Ascend(nil, func(f chain.Flag) bool { got = append(got, f); return true })
	if !slices.Equal(got, want) {
		t.Fatal("order lost by the merges")
	}
	for _, f := range want {
		s.Delete(f)
	}
	if s.Len() != 0 || len(s.blocks) != 0 {
		t.Fatalf("emptied: %d flags in %d blocks", s.Len(), len(s.blocks))
	}
}
