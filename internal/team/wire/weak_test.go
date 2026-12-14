package wire

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// weakKeys returns the 14 small-order Ed25519 public-key encodings
// (8 canonical, 6 non-canonical), little-endian hex.
func weakKeys(t testing.TB) [][]byte {
	t.Helper()
	ff := strings.Repeat("ff", 30)
	z := strings.Repeat("00", 30)
	var out [][]byte
	for _, h := range []string{
		"01" + z + "00",  // identity
		"ec" + ff + "7f", // order 2
		"00" + z + "00",  // order 4
		"00" + z + "80",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"01" + z + "80", // non-canonical
		"ec" + ff + "ff",
		"ed" + ff + "7f",
		"ed" + ff + "ff",
		"ee" + ff + "7f",
		"ee" + ff + "ff",
	} {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad test vector %s", h)
		}
		out = append(out, b)
	}
	return out
}

func TestValidEd25519(t *testing.T) {
	for i, k := range weakKeys(t) {
		if ValidEd25519(k) {
			t.Errorf("weak key %d (%x) accepted", i, k)
		}
	}
	// Every other y >= p is non-canonical too.
	nc := make([]byte, 32)
	for i := range nc {
		nc[i] = 0xff
	}
	nc[31] = 0x7f
	if ValidEd25519(nc) {
		t.Error("y = 2^255-1 accepted")
	}
	for i := 0; i < 64; i++ {
		pub, _, _ := ed25519.GenerateKey(nil)
		if !ValidEd25519(pub) {
			t.Fatalf("random key %x refused", pub)
		}
	}
	if ValidEd25519(make([]byte, 31)) || ValidEd25519(nil) {
		t.Error("wrong length accepted")
	}
}

// TestVerifyRefusesWeakKey: for the identity point, R = identity, S = 0
// verifies on every message under crypto/ed25519; Verify must refuse it
// because of the key.
func TestVerifyRefusesWeakKey(t *testing.T) {
	weak := ed25519.PublicKey(weakKeys(t)[0])
	forged := make([]byte, 64)
	forged[0] = 1
	msg, _ := signedMessage("dom", []byte("anything"))
	if !ed25519.Verify(weak, msg, forged) {
		t.Fatal("test premise: stdlib should accept the forgery")
	}
	s := Signed{Alg: AlgEd25519, Signer: KeyID(weak), Domain: "dom", Body: []byte("anything"), Sig: forged}
	if err := s.Verify(weak); !errors.Is(err, ErrBadSig) {
		t.Fatalf("forgery under a small-order key: got %v", err)
	}
}
