package sshagent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

// B-12: a stored key is parsed from its own PEM decode, whose bytes (the
// raw OpenSSH private blob) are wiped; the result is the key x/crypto
// parses.
func TestParsePrivateWipesDecodedBlob(t *testing.T) {
	var pems [][]byte
	for _, kind := range []string{KindEd25519, KindECDSAP256, KindRSA4096} {
		p, _, err := Generate(kind)
		if err != nil {
			t.Fatal(err)
		}
		pems = append(pems, p)
	}
	for _, c := range []elliptic.Curve{elliptic.P384(), elliptic.P521()} {
		k, _ := ecdsa.GenerateKey(c, rand.Reader)
		p, _, err := encode(k)
		if err != nil {
			t.Fatal(err)
		}
		pems = append(pems, p)
	}
	for i, p := range pems {
		var decoded []byte
		afterParse = func(b []byte) { decoded = b }
		k, err := parsePrivate(p)
		afterParse = nil
		if err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		if decoded == nil {
			t.Fatalf("key %d: not parsed from its own decode", i)
		}
		for _, b := range decoded {
			if b != 0 {
				t.Fatalf("key %d: decoded private blob not wiped", i)
			}
		}
		want, err := ssh.ParseRawPrivateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		s1, err1 := ssh.NewSignerFromKey(k)
		s2, err2 := ssh.NewSignerFromKey(want)
		if err1 != nil || err2 != nil || string(s1.PublicKey().Marshal()) != string(s2.PublicKey().Marshal()) {
			t.Fatalf("key %d: parsed key differs from x/crypto's (%v %v)", i, err1, err2)
		}
		if _, err := s1.Sign(rand.Reader, []byte("x")); err != nil {
			t.Fatalf("key %d: sign: %v", i, err)
		}
	}
	// Corrupt input is a bad key, not a panic.
	for _, bad := range [][]byte{[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), nil} {
		if _, err := parsePrivate(bad); err == nil {
			t.Fatal("corrupt key parsed")
		}
	}
}
