package proto

import (
	"testing"
)

func FuzzUnmarshalChainProofsReq(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{ChainProofsReq{Shard: [32]byte{1}, Size: 9, OldSize: 3, Indices: []uint64{1, 2}}.Marshal(),
		ChainProofsReq{Size: 1}.Marshal(), nil}, UnmarshalChainProofsReq)
}

func FuzzUnmarshalChainProofs(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{ChainProofs{Consistency: [][32]byte{{3}}, Records: []ChainLeaf{{Index: 1, Leaf: []byte("rec"), Proof: [][32]byte{{4}}}}}.Marshal(),
		ChainProofs{}.Marshal(), nil}, UnmarshalChainProofs)
}
