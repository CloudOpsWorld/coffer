package proto

import (
	"testing"

	"coffer/internal/team/chain"
)

func FuzzUnmarshalRotateListReq(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{RotateListReq{}.Marshal(), RotateListReq{Scope: "ops", Released: true, After: 1024}.Marshal(),
		RotateListReq{Scope: "db", All: true}.Marshal(), {0, 0, 0, 0, 1, 1, 0, 0, 0, 0}, nil}, UnmarshalRotateListReq)
}

func FuzzUnmarshalRotateList(f *testing.F) {
	flag := chain.Flag{Item: [16]byte{1}, V: 2, Scope: "ops", Reason: chain.FlagAdminK1, Member: [32]byte{3}, Time: 4}
	release := flag
	release.Reason = 0 // a release (Released)
	l := RotateList{Flags: []FlagView{{Flag: flag, Current: 3}, {Flag: release, Current: 2}}, More: true}
	fuzzRoundTrip(f, [][]byte{l.Marshal(), RotateList{}.Marshal(), nil}, UnmarshalRotateList)
}

// TestRotateListCodec: both round-trip; Released with All, a reason past
// FlagGroupGrant, a flag byte not 0 or 1, a scope over chain.MaxScope,
// more than MaxRotateList flags and trailing bytes are refused; a page of
// MaxRotateList flags of the longest scope fits a frame.
func TestRotateListCodec(t *testing.T) {
	q := RotateListReq{Scope: "ops", Released: true, After: 7}
	if got, err := UnmarshalRotateListReq(q.Marshal()); err != nil || got != q {
		t.Fatalf("request round trip: %+v %v", got, err)
	}
	if n, _ := MaxBody(TypeRotateList); n != 4+128+1+1+4 || len(RotateListReq{Scope: string(make([]byte, chain.MaxScope)), After: 1}.Marshal()) != n {
		t.Fatalf("request cap %d", n)
	}
	for name, b := range map[string][]byte{
		"released and all": RotateListReq{Released: true, All: true}.Marshal(),
		"flag byte 2":      {0, 0, 0, 0, 2, 0, 0, 0, 0, 0},
		"long scope":       RotateListReq{Scope: string(make([]byte, chain.MaxScope+1))}.Marshal(),
		"trailing":         append(RotateListReq{}.Marshal(), 0),
	} {
		if _, err := UnmarshalRotateListReq(b); err == nil {
			t.Errorf("request %s: accepted", name)
		}
	}
	long := chain.Flag{Scope: string(make([]byte, chain.MaxScope)), Reason: chain.FlagGroupGrant}
	l := RotateList{More: true}
	for i := range MaxRotateList {
		long.V = uint64(i)
		l.Flags = append(l.Flags, FlagView{Flag: long, Current: uint64(i + 1)})
	}
	b := l.Marshal()
	if len(b) > MaxFrame-64 {
		t.Fatalf("a full page is %d bytes", len(b))
	}
	got, err := UnmarshalRotateList(b)
	if err != nil || len(got.Flags) != MaxRotateList || !got.More || !got.Flags[1].Resolved() || got.Flags[1].V != 1 {
		t.Fatalf("list round trip: %d flags, %v", len(got.Flags), err)
	}
	over := RotateList{Flags: append(l.Flags, l.Flags[0])}
	bad := RotateList{Flags: []FlagView{{Flag: chain.Flag{Reason: chain.FlagGroupGrant + 1}}}}
	for name, b := range map[string][]byte{
		"too many": over.Marshal(), "reason 5": bad.Marshal(), "more 2": append(RotateList{}.Marshal()[:2], 2),
		"trailing": append(RotateList{}.Marshal(), 0),
	} {
		if _, err := UnmarshalRotateList(b); err == nil {
			t.Errorf("list %s: accepted", name)
		}
	}
}
