package groupkey

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// fuzzSeeds is a valid key body and a valid wrap body.
func fuzzSeeds(f *testing.F) (key, wrap []byte) {
	w := newWorld(f)
	s, p, err := New(w.st, testGroup, w.m1, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	defer p.Wipe()
	ws, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		f.Fatal(err)
	}
	return s.Body, ws.Body
}

// FuzzUnmarshalKey: the decoder never panics, and what it accepts
// re-encodes to the same bytes.
func FuzzUnmarshalKey(f *testing.F) {
	key, wrap := fuzzSeeds(f)
	f.Add(key)
	f.Add(wrap)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := UnmarshalKey(b)
		if err != nil {
			return
		}
		if !bytes.Equal(k.Marshal(), b) {
			t.Fatal("accepted a key body that is not canonical")
		}
	})
}

// FuzzUnmarshalWrap: the decoder never panics, and what it accepts
// re-encodes to the same bytes.
func FuzzUnmarshalWrap(f *testing.F) {
	key, wrap := fuzzSeeds(f)
	f.Add(wrap)
	f.Add(key)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		w, err := UnmarshalWrap(b)
		if err != nil {
			return
		}
		if !bytes.Equal(w.Marshal(), b) {
			t.Fatal("accepted a wrap body that is not canonical")
		}
	})
}
