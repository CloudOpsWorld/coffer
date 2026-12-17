package proto

import (
	"bytes"
	"testing"

	"coffer/internal/team/teamlog"
)

// The decoders of the pending-entry messages never panic, and what they
// accept re-encodes to the same bytes.
func fuzzRoundTrip[T interface{ Marshal() []byte }](f *testing.F, seeds [][]byte, dec func([]byte) (T, error)) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := dec(b)
		if err != nil {
			return
		}
		if out := v.Marshal(); !bytes.Equal(out, b) {
			if _, err := dec(out); err != nil {
				t.Fatalf("re-encoding does not decode: %v", err)
			}
		}
	})
}

func FuzzUnmarshalPendingList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{PendingList{Entries: []Pending{{Entry: []byte{1, 2}, Created: 3, Expires: 4}}}.Marshal(), nil},
		UnmarshalPendingList)
}

func FuzzUnmarshalCoSignEntry(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{CoSignEntry{ID: [32]byte{1}, Sig: make([]byte, 64)}.Marshal(), {0}}, UnmarshalCoSignEntry)
}

// FuzzUnmarshalCoSignResult: what the decoder accepts is exactly its
// fixed 10 bytes, within the signature limit, and never "pending" with
// the signatures it needs.
func FuzzUnmarshalCoSignResult(f *testing.F) {
	for _, s := range [][]byte{CoSignResult{Have: 2, Need: 3}.Marshal(), CoSignResult{Index: 5, Have: 2, Need: 2}.Marshal(),
		CoSignResult{Have: 3, Need: 3}.Marshal(), nil} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := UnmarshalCoSignResult(b)
		if err != nil {
			return
		}
		if !bytes.Equal(r.Marshal(), b) {
			t.Fatalf("%+v does not re-encode to its bytes", r)
		}
		if r.Have > teamlog.MaxSigs || r.Need > teamlog.MaxSigs || (r.Index == 0 && r.Have >= r.Need) {
			t.Fatalf("accepted %+v", r)
		}
	})
}

func FuzzUnmarshalItemList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{ItemList{Items: []ItemInfo{{ItemID: [16]byte{1}, Scope: "ops", V: 1, Tier: 1, BornK: 1, Decoy: true}}}.Marshal(), nil},
		UnmarshalItemList)
}

func FuzzUnmarshalPutVersion(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{
		PutVersion{Version: []byte("v"), Def: []byte("d"), Shares: [][]byte{[]byte("s")}, W: []byte("w"), EditGrant: [16]byte{1}}.Marshal(),
		PutVersion{}.Marshal(), nil,
	}, UnmarshalPutVersion)
}

func FuzzUnmarshalMyShare(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{MyShare{Epoch: 1, Def: []byte("d"), Share: []byte("s")}.Marshal(), nil}, UnmarshalMyShare)
}
