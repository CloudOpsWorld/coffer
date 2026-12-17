package merkle

// Sparse is a perfect Merkle tree of 2^depth leaves of which only a few
// are set: every subtree holding none has a root given by pad (a value
// that must look like any node hash to whoever does not know how it was
// made: a keyed hash). Building it costs O(m · (depth − log m)) hashes for
// m leaves set, not O(2^depth), and its roots and proofs are those of
// the RFC 9162 tree over all 2^depth leaves (VerifyInclusion at size
// 2^depth checks them): an alert batch's commitment (T11-5), whose
// readers learn of one leaf only its value and its path, not where the
// others are or how many.
type Sparse struct {
	depth int
	pad   func(level int, index uint64) [32]byte
	nodes map[sparseKey][32]byte // the nodes over at least one leaf set
}

type sparseKey struct {
	level int
	index uint64
}

// NewSparse builds the tree with leaves (slot → leaf hash, each slot
// below 2^depth; depth at most 32).
func NewSparse(depth int, leaves map[uint64][32]byte, pad func(level int, index uint64) [32]byte) *Sparse {
	t := &Sparse{depth: depth, pad: pad, nodes: make(map[sparseKey][32]byte, 2*len(leaves))}
	level := make(map[uint64]bool, len(leaves))
	for i, h := range leaves {
		if i >= 1<<depth {
			panic("merkle: sparse leaf past the tree")
		}
		t.nodes[sparseKey{0, i}] = h
		level[i] = true
	}
	for l := 1; l <= depth; l++ {
		up := make(map[uint64]bool, len(level))
		for i := range level {
			k := i >> 1
			if up[k] {
				continue
			}
			up[k] = true
			t.nodes[sparseKey{l, k}] = nodeHash(t.node(l-1, 2*k), t.node(l-1, 2*k+1))
		}
		level = up
	}
	return t
}

func (t *Sparse) node(level int, index uint64) [32]byte {
	if h, ok := t.nodes[sparseKey{level, index}]; ok {
		return h
	}
	return t.pad(level, index)
}

// Size is the number of leaves, 2^depth.
func (t *Sparse) Size() uint64 { return 1 << t.depth }

// Root is the tree's root.
func (t *Sparse) Root() [32]byte { return t.node(t.depth, 0) }

// InclusionProof is the audit path of slot, leaf to root.
func (t *Sparse) InclusionProof(slot uint64) ([][32]byte, error) {
	if slot >= t.Size() {
		return nil, ErrRange
	}
	out := make([][32]byte, 0, t.depth)
	for l := 0; l < t.depth; l++ {
		out = append(out, t.node(l, (slot>>l)^1))
	}
	return out, nil
}
