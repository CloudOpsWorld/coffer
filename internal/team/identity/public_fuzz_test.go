package identity

import (
	"bytes"
	"testing"
)

// FuzzUnmarshalPublic (final review m-1): a stranger's join request
// carries a Public; the decoder never panics, and what it accepts is
// Valid and re-encodes to the same bytes.
func FuzzUnmarshalPublic(f *testing.F) {
	id, err := New([16]byte{1})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(id.Public().Marshal())
	id.Wipe()
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := UnmarshalPublic(b)
		if err != nil {
			return
		}
		if !p.Valid() || !bytes.Equal(p.Marshal(), b) {
			t.Fatal("accepted a public identity that is not valid or not canonical")
		}
	})
}
