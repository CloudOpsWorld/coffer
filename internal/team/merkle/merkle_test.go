package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
)

var refLeavesHex = []string{
	"", "00", "10", "2021", "3031", "40414243",
	"5051525354555657", "606162636465666768696a6b6c6d6e6f",
}

const (
	refRoot1 = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
	refRoot8 = "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"
)

// naiveMTH is an independent recursive MTH over raw data using only sha256.
func naiveMTH(data [][]byte) [32]byte {
	switch len(data) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return sha256.Sum256(append([]byte{0x00}, data[0]...))
	}
	k := 1
	for k*2 < len(data) {
		k *= 2
	}
	l, r := naiveMTH(data[:k]), naiveMTH(data[k:])
	buf := append([]byte{0x01}, l[:]...)
	buf = append(buf, r[:]...)
	return sha256.Sum256(buf)
}

func hexOf(h [32]byte) string { return hex.EncodeToString(h[:]) }

func refData(t *testing.T) [][]byte {
	var out [][]byte
	for _, h := range refLeavesHex {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func TestVectorsRFC6962(t *testing.T) {
	data := refData(t)
	// Independent check of the claimed constants.
	if got := hexOf(naiveMTH(data[:1])); got != refRoot1 {
		t.Fatalf("naive size-1 root %s != constant %s", got, refRoot1)
	}
	if got := hexOf(naiveMTH(data)); got != refRoot8 {
		t.Fatalf("naive size-8 root %s != constant %s", got, refRoot8)
	}
	var leaves [][32]byte
	for _, d := range data {
		leaves = append(leaves, LeafHash(d))
	}
	if got := hexOf(Root(leaves[:1])); got != refRoot1 {
		t.Fatalf("Root size 1 = %s", got)
	}
	if got := hexOf(Root(leaves)); got != refRoot8 {
		t.Fatalf("Root size 8 = %s", got)
	}
}

func mkLeaves(n int, salt string) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		out[i] = LeafHash([]byte(fmt.Sprintf("%s-%d", salt, i)))
	}
	return out
}

func TestRootMatchesNaiveAllSizes(t *testing.T) {
	for n := 0; n <= 70; n++ {
		data := make([][]byte, n)
		leaves := make([][32]byte, n)
		for i := range data {
			data[i] = []byte(fmt.Sprintf("d%d", i))
			leaves[i] = LeafHash(data[i])
		}
		if Root(leaves) != naiveMTH(data) {
			t.Fatalf("size %d mismatch", n)
		}
	}
}

func TestInclusionAllSizes(t *testing.T) {
	for n := 1; n <= 64; n++ {
		leaves := mkLeaves(n, "a")
		root := Root(leaves)
		other := Root(mkLeaves(n, "b"))
		for i := 0; i < n; i++ {
			p, err := InclusionProof(uint64(i), leaves)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(uint64(i), uint64(n), leaves[i], p, root); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if n > 1 {
				if VerifyInclusion(uint64((i+1)%n), uint64(n), leaves[i], p, root) == nil {
					t.Fatalf("n=%d i=%d wrong index accepted", n, i)
				}
			}
			if VerifyInclusion(uint64(i), uint64(n), LeafHash([]byte("x")), p, root) == nil {
				t.Fatalf("wrong leaf accepted")
			}
			if VerifyInclusion(uint64(i), uint64(n), leaves[i], p, other) == nil {
				t.Fatalf("wrong root accepted")
			}
			// Note: size is not independently authenticated by an inclusion proof
			// (an opaque subtree hash can stand in for a leaf), so it is not asserted.
			if len(p) > 0 && VerifyInclusion(uint64(i), uint64(n), leaves[i], p[:len(p)-1], root) == nil {
				t.Fatalf("truncated proof accepted")
			}
		}
		if _, err := InclusionProof(uint64(n), leaves); err == nil {
			t.Fatalf("out of range index accepted")
		}
		if VerifyInclusion(uint64(n), uint64(n), leaves[0], nil, root) == nil {
			t.Fatalf("index>=size accepted")
		}
	}
}

func TestConsistencyAllPairs(t *testing.T) {
	for n := 1; n <= 64; n++ {
		leaves := mkLeaves(n, "a")
		rootN := Root(leaves)
		otherN := Root(mkLeaves(n, "b"))
		for m := 1; m <= n; m++ {
			rootM := Root(leaves[:m])
			p, err := ConsistencyProof(uint64(m), leaves)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyConsistency(uint64(m), uint64(n), rootM, rootN, p); err != nil {
				t.Fatalf("m=%d n=%d: %v", m, n, err)
			}
			if VerifyConsistency(uint64(m), uint64(n), rootM, otherN, p) == nil {
				t.Fatalf("m=%d n=%d: different tree accepted", m, n)
			}
			if VerifyConsistency(uint64(m), uint64(n), otherN, rootN, p) == nil && m != n {
				// otherN as rootM is a bogus old root
				t.Fatalf("m=%d n=%d: bogus old root accepted", m, n)
			}
		}
	}
	leaves := mkLeaves(5, "a")
	if _, err := ConsistencyProof(0, leaves); err == nil {
		t.Fatal("m=0 accepted")
	}
	if _, err := ConsistencyProof(6, leaves); err == nil {
		t.Fatal("m>n accepted")
	}
	r := Root(leaves)
	if VerifyConsistency(6, 5, r, r, nil) == nil {
		t.Fatal("m>n verify accepted")
	}
	if VerifyConsistency(0, 5, r, r, nil) == nil {
		t.Fatal("m=0 verify accepted")
	}
}

func TestProofTooLong(t *testing.T) {
	calls := 0
	hashHook = func() { calls++ }
	defer func() { hashHook = nil }()
	long := make([][32]byte, MaxProof+1)
	var z [32]byte
	if err := VerifyInclusion(0, 1<<62, z, long, z); err == nil {
		t.Fatal("long inclusion proof accepted")
	}
	if err := VerifyConsistency(1, 1<<62, z, z, long); err == nil {
		t.Fatal("long consistency proof accepted")
	}
	if calls != 0 {
		t.Fatalf("hashed %d times before refusing", calls)
	}
	// Sanity: the hook does count real hashing.
	leaves := mkLeaves(4, "a")
	Root(leaves)
	if calls == 0 {
		t.Fatal("hook not wired")
	}
}

func TestMaxProofBoundaryNotRefused(t *testing.T) {
	// A proof of exactly MaxProof elements is not refused for length
	// (it simply fails verification).
	p := make([][32]byte, MaxProof)
	var z [32]byte
	err := VerifyInclusion(0, 1<<62, z, p, z)
	if err == nil {
		t.Fatal("garbage accepted")
	}
	if errors.Is(err, ErrProofTooLong) {
		t.Fatal("64-element proof refused for length")
	}
}
