package sym

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestDeriveDistinctInfo(t *testing.T) {
	k := testKey()
	a, b := Derive(k, "a"), Derive(k, "b")
	if len(a) != 32 || len(b) != 32 {
		t.Fatalf("lengths %d %d", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Fatal("distinct info gave equal keys")
	}
	if !bytes.Equal(a, Derive(k, "a")) {
		t.Fatal("Derive not deterministic")
	}
}

func TestDeriveExtrasAreConcatenated(t *testing.T) {
	k := testKey()
	if !bytes.Equal(Derive(k, "x", []byte("1"), []byte("2")), Derive(k, "x12")) {
		t.Fatal("info || extras mismatch")
	}
	if bytes.Equal(Derive(k, "x", []byte("1")), Derive(k, "x", []byte("2"))) {
		t.Fatal("extras ignored")
	}
}

// TestDeriveKnownAnswer pins HKDF-SHA-256(ikm=32x0x07, no salt,
// info="coffer test", L=32).
func TestDeriveKnownAnswer(t *testing.T) {
	got := hex.EncodeToString(Derive(testKey(), "coffer test"))
	if got != knownDerive {
		t.Fatalf("got %s", got)
	}
}

// Computed independently with Python hmac/hashlib (extract with zero salt,
// single expand block).
const knownDerive = "47e1a3628e23b7e3fb33485e665c759ce189dd5b1d5dcc9701d072400738fafc"

// TestArgon2idKnownAnswer copies an Argon2id vector from
// golang.org/x/crypto@v0.45.0/argon2/argon2_test.go (testVectors, mode argon2id,
// time 3, memory 256, threads 2; password "password", salt "somesalt"; generated
// there with the PHC reference CLI). The vector has a 24-byte tag; the tag
// length is an Argon2 input, so it cannot validate the 32-byte Passphrase
// output directly. We check the library against the vector, then that
// Passphrase equals IDKey with the same params and 32-byte output.
func TestArgon2idKnownAnswer(t *testing.T) {
	want, _ := hex.DecodeString("4668d30ac4187e6878eedeacf0fd83c5a0a30db2cc16ef0b")
	pw, salt := []byte("password"), []byte("somesalt")
	if got := argon2.IDKey(pw, salt, 3, 256, 2, 24); !bytes.Equal(got, want) {
		t.Fatalf("library vector mismatch: %x", got)
	}
	p := KDFParams{Memory: 256, Time: 3, Threads: 2, Salt: salt}
	got := Passphrase(pw, p)
	if len(got) != 32 {
		t.Fatalf("len %d", len(got))
	}
	if !bytes.Equal(got, argon2.IDKey(pw, salt, 3, 256, 2, 32)) {
		t.Fatal("Passphrase != IDKey")
	}
}

func TestPassphraseUsesParams(t *testing.T) {
	pw := []byte("pw")
	base := KDFParams{Memory: 64, Time: 1, Threads: 1, Salt: bytes.Repeat([]byte{1}, 16)}
	ref := Passphrase(pw, base)
	salt := base
	salt.Salt = bytes.Repeat([]byte{2}, 16)
	mem := base
	mem.Memory = 128
	tm := base
	tm.Time = 2
	for name, p := range map[string]KDFParams{"salt": salt, "memory": mem, "time": tm} {
		if bytes.Equal(ref, Passphrase(pw, p)) {
			t.Fatalf("changing %s did not change output", name)
		}
	}
	if !bytes.Equal(ref, Passphrase(pw, base)) {
		t.Fatal("not deterministic")
	}
}

func TestDefaultKDFParams(t *testing.T) {
	a, b := DefaultKDFParams(), DefaultKDFParams()
	if a.Memory != 256*1024 || a.Time != 3 || a.Threads != 4 || len(a.Salt) != 16 {
		t.Fatalf("unexpected defaults %+v", a)
	}
	if bytes.Equal(a.Salt, b.Salt) {
		t.Fatal("salt not fresh")
	}
}

func TestKEK(t *testing.T) {
	hw, pk := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	want := Derive(append(append([]byte{}, hw...), pk...), "coffer kek v1")
	if !bytes.Equal(KEK(hw, pk), want) {
		t.Fatal("KEK != Derive(hw||pass)")
	}
	if len(KEK(nil, pk)) != 32 {
		t.Fatal("empty hwSecret must work")
	}
	if bytes.Equal(KEK(nil, pk), KEK(hw, pk)) {
		t.Fatal("hwSecret ignored")
	}
}
