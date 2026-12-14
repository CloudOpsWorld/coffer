// Package merkle implements the RFC 9162 section 2.1 Merkle tree hash,
// inclusion proofs and consistency proofs over SHA-256.
//
// Leaf hash = SHA-256(0x00 || data); node hash = SHA-256(0x01 || left ||
// right). Verifiers refuse a proof longer than MaxProof before hashing
// anything, because proofs may come from a malicious server.
package merkle

import (
	"crypto/sha256"
	"errors"
	"math/bits"
)

// MaxProof is the longest proof (in hashes) any verifier accepts.
const MaxProof = 64

var (
	ErrProofTooLong = errors.New("merkle: proof too long")
	ErrBadProof     = errors.New("merkle: proof does not verify")
	ErrRange        = errors.New("merkle: index or size out of range")
)

// hashHook, when non-nil, is called once per SHA-256 invocation. Tests only.
var hashHook func()

func countHash() {
	if hashHook != nil {
		hashHook()
	}
}

// LeafHash returns SHA-256(0x00 || data).
func LeafHash(data []byte) [32]byte {
	countHash()
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r [32]byte) [32]byte {
	countHash()
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:], l[:])
	copy(buf[33:], r[:])
	return sha256.Sum256(buf[:])
}

// split returns the largest power of two strictly less than n (n >= 2).
func split(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// Root is MTH over already-hashed leaves. The empty tree hashes to
// SHA-256 of the empty string.
func Root(leaves [][32]byte) [32]byte {
	switch len(leaves) {
	case 0:
		countHash()
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := int(split(uint64(len(leaves))))
	return nodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionProof returns the audit path (RFC 9162 PATH) for leaf index.
func InclusionProof(index uint64, leaves [][32]byte) ([][32]byte, error) {
	if index >= uint64(len(leaves)) {
		return nil, ErrRange
	}
	return path(index, leaves), nil
}

func path(m uint64, d [][32]byte) [][32]byte {
	n := uint64(len(d))
	if n <= 1 {
		return nil
	}
	k := split(n)
	if m < k {
		return append(path(m, d[:k]), Root(d[k:]))
	}
	return append(path(m-k, d[k:]), Root(d[:k]))
}

// ConsistencyProof returns the proof (RFC 9162 PROOF) that the tree of the
// first m leaves is a prefix of the whole tree. 1 <= m <= len(leaves).
func ConsistencyProof(m uint64, leaves [][32]byte) ([][32]byte, error) {
	n := uint64(len(leaves))
	if m < 1 || m > n {
		return nil, ErrRange
	}
	if m == n {
		return nil, nil
	}
	return subproof(m, leaves, true), nil
}

func subproof(m uint64, d [][32]byte, b bool) [][32]byte {
	n := uint64(len(d))
	if m == n {
		if b {
			return nil
		}
		return [][32]byte{Root(d)}
	}
	k := split(n)
	if m <= k {
		return append(subproof(m, d[:k], b), Root(d[k:]))
	}
	return append(subproof(m-k, d[k:], false), Root(d[:k]))
}

// VerifyInclusion checks RFC 9162 section 2.1.3.2.
//
// Caller contract: size and root must come from a signed (co-signed) tree
// head, never from the server's proof response. leaf must be computed
// locally with LeafHash, never taken from the server as a hash. For a team
// log entry, hash the entry bytes the server returned, after checking that
// their teamlog.EntryHash is the expected one: the same entry body can be
// logged with different signature lists, so a local re-encoding may not
// match the logged leaf.
func VerifyInclusion(index, size uint64, leaf [32]byte, proof [][32]byte, root [32]byte) error {
	if len(proof) > MaxProof {
		return ErrProofTooLong
	}
	if index >= size {
		return ErrRange
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return ErrBadProof
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || r != root {
		return ErrBadProof
	}
	return nil
}

// VerifyConsistency checks RFC 9162 section 2.1.4.2 for 1 <= m <= n.
//
// Caller contract: m, n, rootM and rootN must come from signed (co-signed)
// tree heads, never from the server's proof response.
func VerifyConsistency(m, n uint64, rootM, rootN [32]byte, proof [][32]byte) error {
	if len(proof) > MaxProof {
		return ErrProofTooLong
	}
	if m < 1 || m > n {
		return ErrRange
	}
	if m == n {
		if len(proof) != 0 || rootM != rootN {
			return ErrBadProof
		}
		return nil
	}
	if len(proof) == 0 {
		return ErrBadProof
	}
	if m&(m-1) == 0 {
		proof = append([][32]byte{rootM}, proof...)
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return ErrBadProof
		}
		if fn&1 == 1 || fn == sn {
			fr = nodeHash(c, fr)
			sr = nodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = nodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || fr != rootM || sr != rootN {
		return ErrBadProof
	}
	return nil
}
