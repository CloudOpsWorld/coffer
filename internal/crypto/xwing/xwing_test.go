package xwing

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// Test vectors: draft-connolly-cfrg-xwing-kem-11, Appendix C, copied verbatim
// from https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt
// into testdata/vectors.json.
//
// Go 1.25's crypto/mlkem exposes no derandomized encapsulation (there is no
// mlkemtest package), so EncapsulateDerand cannot be reproduced without
// reimplementing ML-KEM. Per the task brief, the vectors check key
// generation (pk), the X25519 half of encapsulation (ct_X from eseed), and
// decapsulation (ss from ct). Full encapsulation is covered by round-trip.

type vector struct {
	Seed  string `json:"seed"`
	PK    string `json:"pk"`
	ESeed string `json:"eseed"`
	CT    string `json:"ct"`
	SS    string `json:"ss"`
}

type vectorFile struct {
	Revision string   `json:"revision"`
	Source   string   `json:"source"`
	Vectors  []vector `json:"vectors"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Revision != "draft-connolly-cfrg-xwing-kem-11" || len(f.Vectors) == 0 {
		t.Fatalf("unexpected vector file: rev %q, %d vectors", f.Revision, len(f.Vectors))
	}
	return f.Vectors
}

func TestXWingVectors(t *testing.T) {
	for i, v := range loadVectors(t) {
		seed, pk, eseed, ct, ss := unhex(t, v.Seed), unhex(t, v.PK), unhex(t, v.ESeed), unhex(t, v.CT), unhex(t, v.SS)

		priv, err := NewKeyFromSeed(seed)
		if err != nil {
			t.Fatalf("vector %d: NewKeyFromSeed: %v", i, err)
		}
		if got := priv.Public(); !bytes.Equal(got, pk) {
			t.Errorf("vector %d: public key mismatch", i)
		}

		// X25519 half of EncapsulateDerand: ct_X = X25519(eseed[32:64], base).
		ek, err := ecdh.X25519().NewPrivateKey(eseed[32:64])
		if err != nil {
			t.Fatal(err)
		}
		if got := ek.PublicKey().Bytes(); !bytes.Equal(got, ct[1088:1120]) {
			t.Errorf("vector %d: ct_X mismatch", i)
		}

		got, err := priv.Decapsulate(ct)
		if err != nil {
			t.Fatalf("vector %d: Decapsulate: %v", i, err)
		}
		if !bytes.Equal(got, ss) {
			t.Errorf("vector %d: shared secret mismatch", i)
		}
	}
}

func TestXWingSizes(t *testing.T) {
	if PublicKeySize != 1216 || CiphertextSize != 1120 || SeedSize != 32 {
		t.Fatal("size constants do not match the draft")
	}
}

func TestXWingRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, SeedSize)
	priv, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ss, ct, err := Encapsulate(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 32 || len(ct) != CiphertextSize {
		t.Fatalf("bad lengths: ss %d ct %d", len(ss), len(ct))
	}
	got, err := priv.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, ss) {
		t.Fatal("round-trip shared secret mismatch")
	}
	ss2, ct2, err := Encapsulate(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ss, ss2) || bytes.Equal(ct, ct2) {
		t.Fatal("encapsulation is not randomized")
	}
}

func TestXWingTamperedCiphertext(t *testing.T) {
	v := loadVectors(t)[0]
	priv, err := NewKeyFromSeed(unhex(t, v.Seed))
	if err != nil {
		t.Fatal(err)
	}
	ct := unhex(t, v.CT)
	ct[0] ^= 0x01 // inside ct_M: exercises ML-KEM implicit rejection
	got, err := priv.Decapsulate(ct)
	if err != nil {
		t.Fatalf("tampered ct_M must not error (implicit rejection): %v", err)
	}
	if bytes.Equal(got, unhex(t, v.SS)) {
		t.Fatal("tampered ciphertext produced the original shared secret")
	}
}

func TestXWingBadInputs(t *testing.T) {
	if _, err := NewKeyFromSeed(make([]byte, 31)); err == nil {
		t.Error("short seed accepted")
	}
	priv, err := NewKeyFromSeed(make([]byte, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priv.Decapsulate(make([]byte, CiphertextSize-1)); err == nil {
		t.Error("short ciphertext accepted")
	}
	if _, _, err := Encapsulate(make([]byte, PublicKeySize-1)); err == nil {
		t.Error("short public key accepted")
	}
	pub := priv.Public()
	pub[0] ^= 0xff
	if bytes.Equal(pub, priv.Public()) {
		t.Error("Public() must return a copy")
	}
}
