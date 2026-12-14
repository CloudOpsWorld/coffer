package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func FuzzUnmarshalSigned(f *testing.F) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.Add(Sign(priv, "dom", []byte("body")).Marshal())
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := UnmarshalSigned(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.Marshal(), b) {
			t.Fatalf("not canonical: %x", b)
		}
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		_ = s.Verify(pub) // must not panic
	})
}
