package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// TestSparseMatchesFull (T11-5): a sparse tree's root and proofs are those
// of the full tree whose empty leaves are expanded so that every empty
// subtree hashes to its pad; and they verify at size 2^depth.
func TestSparseMatchesFull(t *testing.T) {
	const depth = 6
	pad := func(l int, k uint64) [32]byte {
		var b [9]byte
		b[0] = byte(l)
		binary.BigEndian.PutUint64(b[1:], k)
		return sha256.Sum256(b[:])
	}
	leaves := map[uint64][32]byte{3: {1}, 17: {2}, 18: {3}, 63: {4}}
	sp := NewSparse(depth, leaves, pad)
	// The full tree, bottom-up, empty subtrees replaced by their pad.
	var full func(l int, k uint64) [32]byte
	full = func(l int, k uint64) [32]byte {
		empty := true
		for i := k << l; i < (k+1)<<l; i++ {
			if _, ok := leaves[i]; ok {
				empty = false
			}
		}
		switch {
		case empty:
			return pad(l, k)
		case l == 0:
			return leaves[k]
		}
		return nodeHash(full(l-1, 2*k), full(l-1, 2*k+1))
	}
	if sp.Root() != full(depth, 0) {
		t.Fatal("root")
	}
	for i, h := range leaves {
		p, err := sp.InclusionProof(i)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyInclusion(i, sp.Size(), h, p, sp.Root()); err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
		if VerifyInclusion(i^1, sp.Size(), h, p, sp.Root()) == nil {
			t.Fatalf("slot %d verifies at %d", i, i^1)
		}
	}
	if _, err := sp.InclusionProof(64); err != ErrRange {
		t.Fatalf("past the tree: %v", err)
	}
	// Building costs about m·depth hashes, not 2^depth.
	defer func() { hashHook = nil }()
	n := 0
	hashHook = func() { n++ }
	big := map[uint64][32]byte{}
	for i := range uint64(10) {
		big[i*811] = [32]byte{byte(i)}
	}
	NewSparse(13, big, pad)
	if n > 10*13 {
		t.Fatalf("%d hashes for 10 leaves of 8192", n)
	}
}
