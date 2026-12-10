package recovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"coffer/internal/crypto/sym"
	"coffer/internal/crypto/xwing"
)

func TestRecoveryStringRoundTrip(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := k.String()
	groups := strings.Split(s, "-")
	if len(groups) != 14 {
		t.Fatalf("want 13 data groups + 1 checksum group, got %d: %q", len(groups), s)
	}
	for _, g := range groups {
		if len(g) != 4 {
			t.Fatalf("group %q is not 4 chars", g)
		}
	}
	k2, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if k2.seed != k.seed {
		t.Fatal("parsed seed differs")
	}
}

func TestRecoveryParseIgnoresSpacingAndCase(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ToLower(strings.ReplaceAll(k.String(), "-", " "))
	s = "  " + strings.ReplaceAll(s, " ", " - ") + " "
	k2, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	if k2.seed != k.seed {
		t.Fatal("parsed seed differs")
	}
	k3, err := Parse(strings.ReplaceAll(k.String(), "-", ""))
	if err != nil || k3.seed != k.seed {
		t.Fatal("ungrouped form not accepted")
	}
}

func TestRecoveryParseBadChecksum(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := []byte(k.String())
	last := len(s) - 1
	orig := s[last]
	if orig == 'A' {
		s[last] = 'B'
	} else {
		s[last] = 'A'
	}
	if s[last] == orig {
		t.Fatal("test bug: checksum char unchanged")
	}
	if _, err := Parse(string(s)); !errors.Is(err, ErrChecksum) {
		t.Fatalf("want ErrChecksum, got %v", err)
	}
}

func TestRecoveryParseRejectsGarbage(t *testing.T) {
	for _, s := range []string{"", "ABCD", strings.Repeat("A", 55), strings.Repeat("1", 56)} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
}

func TestRecoveryParseRejectsNonCanonical(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	flat := []byte(strings.ReplaceAll(k.String(), "-", ""))
	// Char 52 (index 51) carries 1 data bit + 4 padding bits. Setting a
	// padding bit yields a different string for the same seed.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	v := strings.IndexByte(alphabet, flat[51])
	flat[51] = alphabet[v|1]
	if _, err := Parse(string(flat)); err == nil {
		t.Fatal("non-canonical encoding accepted")
	}
}

func TestRecoverySigningKeyDeterministic(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	a, b := k.SigningKey(), k.SigningKey()
	if len(a) != ed25519.PrivateKeySize || !bytes.Equal(a, b) {
		t.Fatal("SigningKey not deterministic")
	}
	msg := []byte("backup")
	if !ed25519.Verify(a.Public().(ed25519.PublicKey), msg, ed25519.Sign(a, msg)) {
		t.Fatal("signature does not verify")
	}
	pub1 := k.KEM().Public()
	pub2 := k.KEM().Public()
	if !bytes.Equal(pub1, pub2) || len(pub1) != xwing.PublicKeySize {
		t.Fatal("KEM not deterministic")
	}
}

func TestRecoveryWipe(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	if k.seed != [32]byte{} {
		t.Fatal("seed not wiped")
	}
}

func TestWrapUnwrap(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	vdk := bytes.Repeat([]byte{0x42}, 32)
	aad := []byte("header")
	blob, err := Wrap(k.KEM().Public(), vdk, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(k.KEM(), blob, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, vdk) {
		t.Fatal("unwrapped vdk differs")
	}
	if _, err := Unwrap(k.KEM(), blob, []byte("other")); !errors.Is(err, sym.ErrAuth) {
		t.Fatalf("wrong aad: want ErrAuth, got %v", err)
	}
	if _, err := Unwrap(k.KEM(), blob[:xwing.CiphertextSize], aad); !errors.Is(err, sym.ErrAuth) {
		t.Fatalf("truncated: want ErrAuth, got %v", err)
	}
}

func TestUnwrapWrongKey(t *testing.T) {
	k1, _ := Generate()
	k2, _ := Generate()
	blob, err := Wrap(k1.KEM().Public(), []byte("vault-data-key-0123456789abcdef!"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(k2.KEM(), blob, nil); !errors.Is(err, sym.ErrAuth) {
		t.Fatalf("want sym.ErrAuth, got %v", err)
	}
}
