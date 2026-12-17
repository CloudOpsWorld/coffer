package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
)

func testLeaves(n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(i))
		out[i] = sha256.Sum256(b[:])
	}
	return out
}

// TestTreeMatches (T11-2): a Tree's roots and proofs at every size up to
// its own equal those over the leaves, for every index.
func TestTreeMatches(t *testing.T) {
	leaves := testLeaves(70)
	tr := NewTree(nil)
	for n := 1; n <= len(leaves); n++ {
		tr.Append(leaves[n-1])
		view := tr.Snapshot()
		for size := 1; size <= n; size++ {
			r, err := view.Root(uint64(size))
			if err != nil || r != Root(leaves[:size]) {
				t.Fatalf("root at %d of %d: %v", size, n, err)
			}
			for i := range size {
				got, err := view.InclusionProof(uint64(i), uint64(size))
				want, _ := InclusionProof(uint64(i), leaves[:size])
				if err != nil || !slices.Equal(got, want) {
					t.Fatalf("proof of %d at %d (tree %d): %v", i, size, n, err)
				}
			}
		}
	}
	if _, err := tr.InclusionProof(5, 71); err != ErrRange {
		t.Fatalf("past the tree: %v", err)
	}
	if r, _ := NewTree(nil).Root(0); r != Root(nil) {
		t.Fatal("empty root")
	}
}

// TestTreeProofWorkBounded (T11-2): once built, a proof costs O(log² n)
// hashes: doubling the tree does not double the hashes of 256 proofs at
// a ragged size, and they stay far below the leaves' count.
func TestTreeProofWorkBounded(t *testing.T) {
	defer func() { hashHook = nil }()
	cost := func(n int) int {
		tr := NewTree(testLeaves(n))
		count := 0
		hashHook = func() { count++ }
		size := uint64(n - 3) // ragged
		for i := range uint64(256) {
			if _, err := tr.InclusionProof(i*size/256, size); err != nil {
				t.Fatal(err)
			}
		}
		hashHook = nil
		return count
	}
	small, big := cost(1<<14), cost(1<<15)
	if big >= 2*small || big > 256*16*16 {
		t.Fatalf("256 proofs: %d hashes at 16k leaves, %d at 32k", small, big)
	}
}
