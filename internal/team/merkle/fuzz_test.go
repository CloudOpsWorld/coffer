package merkle

import "testing"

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

func FuzzVerifyInclusion(f *testing.F) {
	f.Add(uint64(0), uint64(1), make([]byte, 32), make([]byte, 64), make([]byte, 32))
	f.Add(uint64(1<<63), uint64(1<<63+1), make([]byte, 32), make([]byte, 32*70), make([]byte, 32))
	f.Add(uint64(3), uint64(0), []byte{1}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, index, size uint64, leaf, proof, root []byte) {
		_ = VerifyInclusion(index, size, root32(leaf), splitProof(proof), root32(root))
	})
}

func FuzzVerifyConsistency(f *testing.F) {
	f.Add(uint64(1), uint64(2), make([]byte, 32), make([]byte, 32), make([]byte, 64))
	f.Add(uint64(0), uint64(1<<63), make([]byte, 32), make([]byte, 32), make([]byte, 32*70))
	f.Add(uint64(1<<63-1), uint64(1<<63+5), []byte{}, []byte{}, make([]byte, 32*3))
	f.Fuzz(func(t *testing.T, m, n uint64, rootM, rootN, proof []byte) {
		_ = VerifyConsistency(m, n, root32(rootM), root32(rootN), splitProof(proof))
	})
}
