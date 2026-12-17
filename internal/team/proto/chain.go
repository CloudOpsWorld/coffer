package proto

import (
	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

// ChainProofsReq asks for proofs about the chain of Shard at Size (a size
// the caller read in a co-signed head): a consistency proof from OldSize
// (none when OldSize is 0) and, for each index, the record and its
// inclusion proof.
type ChainProofsReq struct {
	Shard         [32]byte
	Size, OldSize uint64
	Indices       []uint64
}

// chainProofsReqSize is the largest ChainProofsReq.
const chainProofsReqSize = 32 + 8 + 8 + 4 + MaxProofIndices*8

// Marshal is shard[32] ‖ U64 size ‖ U64 old size ‖ U32 n ‖ n × U64 index.
func (r ChainProofsReq) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Shard[:])
	e.U64(r.Size)
	e.U64(r.OldSize)
	e.U32(uint32(len(r.Indices)))
	for _, i := range r.Indices {
		e.U64(i)
	}
	return e.Out()
}

// UnmarshalChainProofsReq strictly decodes a ChainProofsReq of at most
// MaxProofIndices indices.
func UnmarshalChainProofsReq(b []byte) (ChainProofsReq, error) {
	d := wire.NewDec(b, chainProofsReqSize)
	var r ChainProofsReq
	copy(r.Shard[:], d.Fixed(32))
	r.Size, r.OldSize = d.U64(), d.U64()
	n := d.U32()
	if n > MaxProofIndices {
		return ChainProofsReq{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		r.Indices = append(r.Indices, d.U64())
	}
	if err := d.Done(); err != nil {
		return ChainProofsReq{}, err
	}
	return r, nil
}

// ChainLeaf is one chain record (its encoding, at most chain.MaxRecord)
// with its inclusion proof at the request's Size.
type ChainLeaf struct {
	Index uint64
	Leaf  []byte
	Proof [][32]byte
}

// ChainProofs is the ChainProofsReq response: Records in the order of the
// request's indices.
type ChainProofs struct {
	Consistency [][32]byte
	Records     []ChainLeaf
}

// Marshal is path(consistency) ‖ U32 n ‖ n × (U64 index ‖ Bytes(leaf) ‖
// path(proof)).
func (r ChainProofs) Marshal() []byte {
	var e wire.Enc
	putPath(&e, r.Consistency)
	e.U32(uint32(len(r.Records)))
	for _, l := range r.Records {
		e.U64(l.Index)
		e.Bytes(l.Leaf)
		putPath(&e, l.Proof)
	}
	return e.Out()
}

// UnmarshalChainProofs strictly decodes a ChainProofs: at most
// MaxProofIndices records of at most chain.MaxRecord bytes, in at most
// MaxFrame. It verifies nothing (merkle.VerifyConsistency and
// VerifyInclusion against a co-signed head do).
func UnmarshalChainProofs(b []byte) (ChainProofs, error) {
	d := wire.NewDec(b, MaxFrame)
	r := ChainProofs{Consistency: getPath(d)}
	n := d.U32()
	if n > MaxProofIndices {
		return ChainProofs{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		l := ChainLeaf{Index: d.U64(), Leaf: d.Bytes(chain.MaxRecord)}
		l.Proof = getPath(d)
		r.Records = append(r.Records, l)
	}
	if err := d.Done(); err != nil {
		return ChainProofs{}, err
	}
	return r, nil
}
