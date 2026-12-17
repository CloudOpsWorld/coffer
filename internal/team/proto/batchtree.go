package proto

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"coffer/internal/team/merkle"
	"coffer/internal/team/wire"
)

// An alert batch's commitment (T11-5). The digest a KindAlertBatch
// record holds is the root of a perfect Merkle tree of BatchTreeSize
// leaves (merkle.Sparse): one leaf per alert, one for the overflow
// counts, one for the rest of the batch (High, Carried, Log, the
// exclusions), each a salted hash of what it holds, at slots drawn from
// the batch's Seed; every other subtree's root is a keyed hash of the
// Seed (a pad). So the server can prove one alert, or the counts, to a
// reader (BatchProof) and reveal nothing else: not the other alerts (the
// salts make a low-entropy alert unguessable), not where they are (the
// slots are random, so decoy alerts going first shows nowhere), not how
// many (the tree's size is fixed). The Seed, and so the salts, stay in
// the server's batch file.

// BatchTreeDepth is the depth of every alert batch's tree.
const BatchTreeDepth = 13

// BatchTreeSize is its number of leaves: room for MaxBatchAlerts alerts,
// the counts and the rest.
const BatchTreeSize = 1 << BatchTreeDepth

const (
	labelAlertLeaf    = "coffer alert-batch alert\x00"
	labelOverflowLeaf = "coffer alert-batch overflow\x00"
	labelRestLeaf     = "coffer alert-batch rest\x00"
	labelSalt         = "coffer alert-batch salt\x00"
	labelPad          = "coffer alert-batch pad\x00"
	labelSlot         = "coffer alert-batch slot\x00"
)

// BatchSalt is the salt of slot in the batch of seed.
func BatchSalt(seed [32]byte, slot uint16) [32]byte {
	var b [len(labelSalt) + 32 + 2]byte
	n := copy(b[:], labelSalt)
	n += copy(b[n:], seed[:])
	binary.BigEndian.PutUint16(b[n:], slot)
	return sha256.Sum256(b[:])
}

func saltedLeaf(label string, salt [32]byte, body []byte) [32]byte {
	b := make([]byte, 0, len(label)+32+len(body))
	b = append(append(append(b, label...), salt[:]...), body...)
	return merkle.LeafHash(b)
}

// AlertLeaf is the leaf of alert a at a slot salted salt.
func AlertLeaf(salt [32]byte, a Alert) [32]byte { return saltedLeaf(labelAlertLeaf, salt, a.Marshal()) }

// encodeOverflow is U8 m ‖ m × (U8 rule ‖ U32 count), the rules
// ascending, each count non-zero.
func encodeOverflow(e *wire.Enc, o map[uint8]uint32) {
	var rules []uint8
	for r, n := range o {
		if n > 0 {
			rules = append(rules, r)
		}
	}
	slices.Sort(rules)
	e.U8(uint8(len(rules)))
	for _, r := range rules {
		e.U8(r)
		e.U32(o[r])
	}
}

// OverflowLeaf is the leaf of a batch's overflow counts at a slot salted
// salt.
func OverflowLeaf(salt [32]byte, o map[uint8]uint32) [32]byte {
	var e wire.Enc
	encodeOverflow(&e, o)
	return saltedLeaf(labelOverflowLeaf, salt, e.Out())
}

func (b AlertBatch) restLeaf(salt [32]byte) [32]byte {
	var e wire.Enc
	e.U64(b.High)
	e.U32(b.Carried)
	e.U64(b.Log)
	b.encodeExclude(&e)
	return saltedLeaf(labelRestLeaf, salt, e.Out())
}

// Slots are where b's leaves go: one per alert, in order, then the
// overflow counts' and the rest's; distinct, drawn from the Seed.
func (b AlertBatch) Slots() (alerts []uint16, overflow, rest uint16) {
	n := len(b.Alerts) + 2
	used := make(map[uint16]bool, n)
	out := make([]uint16, 0, n)
	var buf [len(labelSlot) + 32 + 4]byte
	k := copy(buf[:], labelSlot)
	k += copy(buf[k:], b.Seed[:])
	for i := uint32(0); len(out) < n; i++ {
		binary.BigEndian.PutUint32(buf[k:], i)
		h := sha256.Sum256(buf[:])
		for j := 0; j+2 <= len(h) && len(out) < n; j += 2 {
			s := binary.BigEndian.Uint16(h[j:]) % BatchTreeSize
			if !used[s] {
				used[s] = true
				out = append(out, s)
			}
		}
	}
	return out[:n-2], out[n-2], out[n-1]
}

// Tree is b's commitment tree.
func (b AlertBatch) Tree() *merkle.Sparse {
	slots, of, rest := b.Slots()
	leaves := make(map[uint64][32]byte, len(slots)+2)
	for i, s := range slots {
		leaves[uint64(s)] = AlertLeaf(BatchSalt(b.Seed, s), b.Alerts[i])
	}
	leaves[uint64(of)] = OverflowLeaf(BatchSalt(b.Seed, of), b.Overflow)
	leaves[uint64(rest)] = b.restLeaf(BatchSalt(b.Seed, rest))
	seed := b.Seed
	return merkle.NewSparse(BatchTreeDepth, leaves, func(l int, k uint64) [32]byte {
		var p [len(labelPad) + 32 + 1 + 8]byte
		n := copy(p[:], labelPad)
		n += copy(p[n:], seed[:])
		p[n] = byte(l)
		binary.BigEndian.PutUint64(p[n+1:], k)
		return sha256.Sum256(p[:])
	})
}

// Root is b's commitment: the digest its chain record holds.
func (b AlertBatch) Root() [32]byte { return b.Tree().Root() }

// BatchProof proves one leaf of an alert batch's tree: its slot, its
// salt and its path (BatchTreeDepth hashes, leaf to root).
type BatchProof struct {
	Slot uint16
	Salt [32]byte
	Path [][32]byte
}

// BatchProofSize is an encoded BatchProof's size.
const BatchProofSize = 2 + 32 + BatchTreeDepth*32

func (p BatchProof) encode(e *wire.Enc) {
	e.U16(p.Slot)
	e.Fixed(p.Salt[:])
	for _, h := range p.Path {
		e.Fixed(h[:])
	}
}

func decodeBatchProof(d *wire.Dec) BatchProof {
	var p BatchProof
	p.Slot = d.U16()
	copy(p.Salt[:], d.Fixed(32))
	p.Path = make([][32]byte, BatchTreeDepth)
	for i := range p.Path {
		copy(p.Path[i][:], d.Fixed(32))
	}
	if p.Slot >= BatchTreeSize {
		d.Fail(errRecords)
	}
	return p
}

// Verify checks that leaf is at p's slot in the batch tree of root.
func (p BatchProof) Verify(leaf, root [32]byte) error {
	if len(p.Path) != BatchTreeDepth {
		return merkle.ErrBadProof
	}
	return merkle.VerifyInclusion(uint64(p.Slot), BatchTreeSize, leaf, p.Path, root)
}

// Prove is the proof of the leaf at slot (one of b.Slots()) of b's tree
// t (b.Tree()).
func (b AlertBatch) Prove(t *merkle.Sparse, slot uint16) BatchProof {
	path, err := t.InclusionProof(uint64(slot))
	if err != nil {
		panic(err)
	}
	return BatchProof{Slot: slot, Salt: BatchSalt(b.Seed, slot), Path: path}
}

// Every batch's leaves fit its tree (Slots would not end otherwise).
var _ = [BatchTreeSize - MaxBatchAlerts - 2]struct{}{}
