package merkle

import (
	"encoding/binary"
	"testing"
)

func splitProof(b []byte) [][32]byte {
	n := len(b) / 32
	if n > 80 {
		n = 80
	}
	out := make([][32]byte, n)
	for i := range out {
		copy(out[i][:], b[i*32:(i+1)*32])
	}
	return out
}

func root32(b []byte) (r [32]byte) { copy(r[:], b); return }

// sel turns fuzz bytes into a mutation selector.
func sel(b []byte) uint64 { r := root32(b); return binary.BigEndian.Uint64(r[:8]) }

// fuzzLeaves returns n distinct leaf hashes derived from seed.
func fuzzLeaves(seed []byte, n uint64) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		out[i] = LeafHash(binary.BigEndian.AppendUint64(append([]byte(nil), seed...), uint64(i)))
	}
	return out
}

// flipOne flips bit k (mod the total bit count) of one of the hashes.
func flipOne(k uint64, hashes ...*[32]byte) {
	k %= uint64(len(hashes)) * 256
	hashes[k/256][k%256/8] ^= 1 << (k % 8)
}

func FuzzVerifyInclusion(f *testing.F) {
	f.Add(uint64(0), uint64(1), make([]byte, 32), make([]byte, 64), make([]byte, 32))
	f.Add(uint64(1<<63), uint64(1<<63+1), make([]byte, 32), make([]byte, 32*70), make([]byte, 32))
	f.Add(uint64(3), uint64(0), []byte{1}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, index, size uint64, leaf, proof, root []byte) {
		// Hostile input: must not panic.
		_ = VerifyInclusion(index, size, root32(leaf), splitProof(proof), root32(root))

		// Oracle: a real proof verifies, and any single bit flip in the
		// proof, the leaf or the root does not.
		n := 1 + size%70
		i := index % n
		leaves := fuzzLeaves(leaf, n)
		p, err := InclusionProof(i, leaves)
		if err != nil {
			t.Fatal(err)
		}
		r, l := Root(leaves), leaves[i]
		if err := VerifyInclusion(i, n, l, p, r); err != nil {
			t.Fatalf("valid proof (%d of %d) refused: %v", i, n, err)
		}
		hashes := []*[32]byte{&l, &r}
		for j := range p {
			hashes = append(hashes, &p[j])
		}
		flipOne(sel(root), hashes...)
		if VerifyInclusion(i, n, l, p, r) == nil {
			t.Fatalf("mutated proof (%d of %d) accepted", i, n)
		}
	})
}

func FuzzVerifyConsistency(f *testing.F) {
	f.Add(uint64(1), uint64(2), make([]byte, 32), make([]byte, 32), make([]byte, 64))
	f.Add(uint64(0), uint64(1<<63), make([]byte, 32), make([]byte, 32), make([]byte, 32*70))
	f.Add(uint64(1<<63-1), uint64(1<<63+5), []byte{}, []byte{}, make([]byte, 32*3))
	f.Fuzz(func(t *testing.T, m, n uint64, rootM, rootN, proof []byte) {
		// Hostile input: must not panic.
		_ = VerifyConsistency(m, n, root32(rootM), root32(rootN), splitProof(proof))

		// Oracle: a real proof verifies, and any single bit flip in the
		// proof or either root does not.
		size := 1 + n%70
		old := 1 + m%size
		leaves := fuzzLeaves(proof, size)
		p, err := ConsistencyProof(old, leaves)
		if err != nil {
			t.Fatal(err)
		}
		rm, rn := Root(leaves[:old]), Root(leaves)
		if err := VerifyConsistency(old, size, rm, rn, p); err != nil {
			t.Fatalf("valid proof (%d to %d) refused: %v", old, size, err)
		}
		hashes := []*[32]byte{&rm, &rn}
		for j := range p {
			hashes = append(hashes, &p[j])
		}
		flipOne(sel(rootM), hashes...)
		if VerifyConsistency(old, size, rm, rn, p) == nil {
			t.Fatalf("mutated proof (%d to %d) accepted", old, size)
		}
	})
}
