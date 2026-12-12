package machw

// Runs on every platform (no cgo): the scalar-less peer-point generator.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func TestNewPeerPoint(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		pt, err := newPeerPoint(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(pt) != 65 || pt[0] != 4 {
			t.Fatalf("point %x is not 65-byte uncompressed", pt)
		}
		pub, err := ecdh.P256().NewPublicKey(pt) // on the curve, not the identity
		if err != nil {
			t.Fatalf("crypto/ecdh rejects %x: %v", pt, err)
		}
		if !bytes.Equal(pub.Bytes(), pt) {
			t.Fatal("re-encoding differs")
		}
		// Usable as an ECDH peer.
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		if _, err := k.ECDH(pub); err != nil {
			t.Fatalf("ECDH with the point: %v", err)
		}
		if seen[string(pt)] {
			t.Fatal("repeated point")
		}
		seen[string(pt)] = true
	}
}

// Deterministic source: both y parities occur, and a failing source errors.
func TestNewPeerPointParityAndErrors(t *testing.T) {
	parity := map[byte]bool{}
	for i := byte(0); i < 32; i++ {
		seed := sha256.Sum256([]byte{i})
		r := bytes.NewReader(bytes.Repeat(seed[:], 300))
		pt, err := newPeerPoint(r)
		if err != nil {
			t.Fatal(err)
		}
		parity[pt[64]&1] = true
	}
	if !parity[0] || !parity[1] {
		t.Fatal("y parity is not randomised")
	}
	if _, err := newPeerPoint(bytes.NewReader(make([]byte, 10))); err == nil {
		t.Fatal("short randomness did not fail")
	}
	// x = p (all 0xff... ≥ p) forever: no point, error rather than a loop.
	if _, err := newPeerPoint(bytes.NewReader(bytes.Repeat([]byte{0xff}, 33*256))); err == nil {
		t.Fatal("x ≥ p was accepted")
	}
}
