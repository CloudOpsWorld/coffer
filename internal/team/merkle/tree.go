package merkle

import "math/bits"

// Tree keeps a growing list of leaf hashes with the root of every
// complete, aligned subtree of 2^l leaves (level l, at index j: leaves
// j·2^l to (j+1)·2^l), so a proof or root at any size up to its own
// costs O(log² n) hashes instead of O(n) (T11-2): a perfect subtree never
// changes once complete, and only the ragged right edge is hashed. An
// Append costs at most log n hashes.
//
// A Tree is not safe for concurrent use; Snapshot hands a reader a view
// that later Appends never write into.
type Tree struct {
	levels [][][32]byte // levels[0]: the leaves
}

// NewTree is a Tree of leaves.
func NewTree(leaves [][32]byte) *Tree {
	t := &Tree{}
	for _, l := range leaves {
		t.Append(l)
	}
	return t
}

// Len is the number of leaves.
func (t *Tree) Len() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

// Append adds one leaf hash.
func (t *Tree) Append(leaf [32]byte) {
	if len(t.levels) == 0 {
		t.levels = append(t.levels, nil)
	}
	t.levels[0] = append(t.levels[0], leaf)
	for l := 0; len(t.levels[l])%2 == 0; l++ {
		n := len(t.levels[l])
		h := nodeHash(t.levels[l][n-2], t.levels[l][n-1])
		if l+1 == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		t.levels[l+1] = append(t.levels[l+1], h)
	}
}

// Snapshot is a read-only view of t as it is now: its level slices are
// clipped, so a later Append on t reallocates or writes past them, never
// into what the view reads. The view may be read with no lock while t is
// appended to.
func (t *Tree) Snapshot() *Tree {
	v := &Tree{levels: make([][][32]byte, len(t.levels))}
	for l, lv := range t.levels {
		v.levels[l] = lv[:len(lv):len(lv)]
	}
	return v
}

// rangeRoot is the RFC 9162 root of leaves [a, b) (a < b): a stored node
// when the range is an aligned power of two, else split as MTH splits.
func (t *Tree) rangeRoot(a, b uint64) [32]byte {
	n := b - a
	if n&(n-1) == 0 {
		l := bits.TrailingZeros64(n)
		if a%n == 0 && l < len(t.levels) && a>>l < uint64(len(t.levels[l])) {
			return t.levels[l][a>>l]
		}
	}
	if n == 1 {
		return t.levels[0][a]
	}
	k := split(n)
	return nodeHash(t.rangeRoot(a, a+k), t.rangeRoot(a+k, b))
}

// Root is the RFC 9162 root of the first size leaves (size ≤ Len).
func (t *Tree) Root(size uint64) ([32]byte, error) {
	if size > t.Len() {
		return [32]byte{}, ErrRange
	}
	if size == 0 {
		return Root(nil), nil
	}
	return t.rangeRoot(0, size), nil
}

// InclusionProof is the audit path of leaf index in the tree of the first
// size leaves (index < size ≤ Len), as InclusionProof over those leaves.
func (t *Tree) InclusionProof(index, size uint64) ([][32]byte, error) {
	if index >= size || size > t.Len() {
		return nil, ErrRange
	}
	var out [][32]byte
	a, b := uint64(0), size
	for b-a > 1 {
		k := split(b - a)
		if index < a+k {
			out = append(out, t.rangeRoot(a+k, b))
			b = a + k
		} else {
			out = append(out, t.rangeRoot(a, a+k))
			a += k
		}
	}
	// Top-down collected; the path runs leaf to root.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ConsistencyProof is the proof that the tree of the first m leaves is a
// prefix of the tree of the first size leaves (1 ≤ m ≤ size ≤ Len), as
// ConsistencyProof over those leaves, at O(log² n) hashes (final review
// M3).
func (t *Tree) ConsistencyProof(m, size uint64) ([][32]byte, error) {
	if m < 1 || m > size || size > t.Len() {
		return nil, ErrRange
	}
	if m == size {
		return nil, nil
	}
	return t.subproof(m, 0, size, true), nil
}

// subproof is RFC 9162 SUBPROOF(m, D[a:b], complete) on t's nodes.
func (t *Tree) subproof(m, a, b uint64, complete bool) [][32]byte {
	n := b - a
	if m == n {
		if complete {
			return nil
		}
		return [][32]byte{t.rangeRoot(a, b)}
	}
	k := split(n)
	if m <= k {
		return append(t.subproof(m, a, a+k, complete), t.rangeRoot(a+k, b))
	}
	return append(t.subproof(m-k, a+k, b, false), t.rangeRoot(a, a+k))
}
