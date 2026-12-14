package proto

import (
	"bytes"
	"testing"
)

// The decoders a stranger, an invite holder or a pre-genesis session can
// reach (final review m-1) never panic; what they accept re-encodes to the
// same bytes (they are strict) and passes their own checks.

func FuzzUnmarshalJoinRequest(f *testing.F) {
	f.Add(JoinRequest{Token: [32]byte{1}, Public: make([]byte, 40), Name: "dana", Sig: make([]byte, 64)}.Marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := UnmarshalJoinRequest(b)
		if err != nil {
			return
		}
		if !ValidName(r.Name) || len(r.Sig) != 64 {
			t.Fatalf("accepted a join request that fails its own checks: %+v", r)
		}
		if !bytes.Equal(r.Marshal(), b) {
			t.Fatal("a join request does not re-encode to the same bytes")
		}
	})
}

func FuzzUnmarshalBootstrap(f *testing.F) {
	f.Add(Bootstrap{Token: [32]byte{1}}.Marshal())
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := UnmarshalBootstrap(b)
		if err != nil {
			return
		}
		if !bytes.Equal(r.Marshal(), b) {
			t.Fatal("a bootstrap does not re-encode to the same bytes")
		}
	})
}
