package chain

import (
	"bytes"
	"testing"
)

func FuzzUnmarshalRecord(f *testing.F) {
	f.Add(sample(KindVersion).Marshal())
	f.Add(sample(KindBadReport).Marshal())
	f.Add([]byte("coffer-chain-v1"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Unmarshal(b)
		if err != nil {
			return
		}
		if len(r.Scope) > MaxScope || len(r.Body) > MaxBody || !r.Kind.Known() {
			t.Fatalf("accepted out of bounds: %+v", r)
		}
		if !bytes.Equal(r.Marshal(), b) {
			t.Fatal("accepted input does not re-marshal to itself")
		}
	})
}

func FuzzUnmarshalFilter(f *testing.F) {
	f.Add(Filter{By: ByItem, Item: [16]byte{1}, Since: 5}.Marshal())
	f.Add(Filter{By: ByScope, Scope: "ops"}.Marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		fl, err := UnmarshalFilter(b)
		if err != nil {
			return
		}
		if !bytes.Equal(fl.Marshal(), b) {
			t.Fatal("accepted input does not re-marshal to itself")
		}
		fl.Match(sample(KindVersion)) // never panics
	})
}

func FuzzUnmarshalFlag(f *testing.F) {
	f.Add(Flag{Scope: "ops", Reason: FlagAdminK1, Time: 3}.Marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		fl, err := UnmarshalFlag(b)
		if err != nil {
			return
		}
		if !bytes.Equal(fl.Marshal(), b) {
			t.Fatal("accepted input does not re-marshal to itself")
		}
	})
}
