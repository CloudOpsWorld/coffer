package proto

import (
	"bytes"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

func groupJobListSeed() GroupJobList {
	return GroupJobList{Jobs: []GroupJob{
		{Kind: GroupJobKey, Group: [16]byte{1}, Rekey: 3, From: 2},
		{Kind: GroupJobWrap, Group: [16]byte{2}, Rekey: 1, From: NoRekey, Missing: [][32]byte{{1}, {2}}},
	}}
}

func FuzzUnmarshalGroupGrantsReq(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{GroupGrantsReq{After: [16]byte{5}}.Marshal(), GroupGrantsReq{}.Marshal(), nil}, UnmarshalGroupGrantsReq)
}

func FuzzUnmarshalGroupGrantList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{
		GroupGrantList{IDs: [][16]byte{{1}, {2}}, More: true}.Marshal(), GroupGrantList{}.Marshal(), nil,
	}, UnmarshalGroupGrantList)
}

func FuzzUnmarshalGroupKeyReq(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{GroupKeyReq{Group: [16]byte{1}, Rekey: 2}.Marshal(), GroupKeyReq{Rekey: LatestRekey}.Marshal(), nil}, UnmarshalGroupKeyReq)
}

func FuzzUnmarshalGroupKeyView(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{
		GroupKeyView{Key: []byte("key"), Complete: true, Wrap: []byte("wrap")}.Marshal(),
		GroupKeyView{Key: []byte("key")}.Marshal(), nil,
	}, UnmarshalGroupKeyView)
}

func FuzzUnmarshalGroupJobList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{groupJobListSeed().Marshal(), GroupJobList{}.Marshal(), nil}, UnmarshalGroupJobList)
}

func FuzzUnmarshalWrapList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{WrapList{Group: [16]byte{1}, Rekey: 2, Wraps: [][]byte{[]byte("w1"), []byte("w2")}}.Marshal(), nil}, UnmarshalWrapList)
}

func FuzzUnmarshalRewrapList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{RewrapList{Grant: [16]byte{1}, Rekey: 2, Rewraps: [][]byte{[]byte("r1")}}.Marshal(), nil}, UnmarshalRewrapList)
}

// TestGroupMessagesRoundTrip: every group message round-trips, and a
// trailing byte or any truncation is refused.
func TestGroupMessagesRoundTrip(t *testing.T) {
	cases := []struct {
		in  interface{ Marshal() []byte }
		dec func([]byte) (any, error)
	}{
		{GroupGrantsReq{After: [16]byte{9}}, func(b []byte) (any, error) { return UnmarshalGroupGrantsReq(b) }},
		{GroupGrantList{IDs: [][16]byte{{1}, {1, 1}, {2}}, More: true}, func(b []byte) (any, error) { return UnmarshalGroupGrantList(b) }},
		{GroupKeyReq{Group: [16]byte{1}, Rekey: LatestRekey}, func(b []byte) (any, error) { return UnmarshalGroupKeyReq(b) }},
		{GroupKeyView{Key: []byte("k"), Complete: true, Wrap: []byte("w")}, func(b []byte) (any, error) { return UnmarshalGroupKeyView(b) }},
		{GroupKeyView{Key: []byte("k")}, func(b []byte) (any, error) { return UnmarshalGroupKeyView(b) }},
		{groupJobListSeed(), func(b []byte) (any, error) { return UnmarshalGroupJobList(b) }},
		{WrapList{Group: [16]byte{1}, Rekey: 4, Wraps: [][]byte{[]byte("a"), []byte("bc")}}, func(b []byte) (any, error) { return UnmarshalWrapList(b) }},
		{RewrapList{Grant: [16]byte{1}, Rekey: 4, Rewraps: [][]byte{[]byte("a")}}, func(b []byte) (any, error) { return UnmarshalRewrapList(b) }},
	}
	for _, c := range cases {
		b := c.in.Marshal()
		got, err := c.dec(b)
		if err != nil {
			t.Fatalf("%T: %v", c.in, err)
		}
		if !bytes.Equal(got.(interface{ Marshal() []byte }).Marshal(), b) {
			t.Fatalf("%T: round trip", c.in)
		}
		if _, err := c.dec(append(bytes.Clone(b), 0)); err == nil {
			t.Fatalf("%T: trailing byte accepted", c.in)
		}
		for i := 0; i < len(b); i++ {
			if _, err := c.dec(b[:i]); err == nil {
				t.Fatalf("%T: truncation to %d accepted", c.in, i)
			}
		}
	}
	// The new request types have their caps.
	for _, ty := range []uint16{TypeGroupGrants, TypeGetGroupKey, TypeGroupJobs, TypePutGroupKey, TypePutGroupWraps, TypePutRewraps} {
		if n, ok := MaxBody(ty); !ok || n > MaxFrame {
			t.Fatalf("type %d: cap %d %v", ty, n, ok)
		}
	}
	if n, _ := MaxBody(TypeGroupGrants); n != 16 {
		t.Fatalf("GroupGrants cap %d", n)
	}
}

// TestGroupMessagesStrict: the decoders refuse what is not canonical.
func TestGroupMessagesStrict(t *testing.T) {
	for name, ids := range map[string][][16]byte{"unsorted": {{2}, {1}}, "duplicate": {{1}, {1}}} {
		if _, err := UnmarshalGroupGrantList(GroupGrantList{IDs: ids}.Marshal()); err == nil {
			t.Errorf("%s group grant ids accepted", name)
		}
	}
	var over GroupGrantList
	for i := range MaxGroupGrants + 1 {
		over.IDs = append(over.IDs, [16]byte{byte(i >> 8), byte(i)})
	}
	if _, err := UnmarshalGroupGrantList(over.Marshal()); err == nil {
		t.Error("a group grant list over the cap accepted")
	}
	for _, k := range []uint8{0, 3, 255} {
		l := GroupJobList{Jobs: []GroupJob{{Kind: k, Rekey: 1}}}
		if _, err := UnmarshalGroupJobList(l.Marshal()); err == nil {
			t.Errorf("job kind %d accepted", k)
		}
	}
	l := GroupJobList{Jobs: []GroupJob{{Kind: GroupJobWrap, Missing: ascending(MaxWrapBatch + 1)}}}
	if _, err := UnmarshalGroupJobList(l.Marshal()); err == nil {
		t.Error("a Missing list over MaxWrapBatch accepted")
	}
	l = GroupJobList{Jobs: []GroupJob{{Kind: GroupJobWrap, Missing: ascending(MaxWrapBatch)}}}
	if _, err := UnmarshalGroupJobList(l.Marshal()); err != nil {
		t.Errorf("a Missing list at MaxWrapBatch: %v", err)
	}
	for name, miss := range map[string][][32]byte{"unsorted": {{2}, {1}}, "duplicate": {{1}, {1}}} {
		if _, err := UnmarshalGroupJobList(GroupJobList{Jobs: []GroupJob{{Kind: GroupJobWrap, Missing: miss}}}.Marshal()); err == nil {
			t.Errorf("%s missing members accepted", name)
		}
	}
	if _, err := UnmarshalGroupJobList(GroupJobList{Jobs: []GroupJob{{Kind: GroupJobKey, Missing: [][32]byte{{1}}}}}.Marshal()); err == nil {
		t.Error("a key job with missing members accepted")
	}
	over2 := GroupJobList{}
	for range MaxGroupJobs + 1 {
		over2.Jobs = append(over2.Jobs, GroupJob{Kind: GroupJobKey})
	}
	if _, err := UnmarshalGroupJobList(over2.Marshal()); err == nil {
		t.Error("too many jobs accepted")
	}
	// Wrap and re-wrap lists: empty, over the count cap, over the size cap, an empty entry.
	wraps := func(n, size int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = make([]byte, size)
		}
		return out
	}
	for name, wl := range map[string]WrapList{
		"no wraps":      {},
		"too many":      {Wraps: wraps(MaxWrapBatch+1, 1)},
		"oversized":     {Wraps: wraps(1, groupkey.MaxSignedWrap+1)},
		"an empty wrap": {Wraps: wraps(1, 0)},
	} {
		if _, err := UnmarshalWrapList(wl.Marshal()); err == nil {
			t.Errorf("wrap list %q accepted", name)
		}
	}
	for name, rl := range map[string]RewrapList{
		"no rewraps": {},
		"too many":   {Rewraps: wraps(items.MaxShares+1, 1)},
		"oversized":  {Rewraps: wraps(1, items.MaxSignedRewrap+1)},
		"an empty":   {Rewraps: wraps(1, 0)},
	} {
		if _, err := UnmarshalRewrapList(rl.Marshal()); err == nil {
			t.Errorf("rewrap list %q accepted", name)
		}
	}
	// A key view needs a key, and its flag is 0 or 1.
	if _, err := UnmarshalGroupKeyView(GroupKeyView{Key: make([]byte, groupkey.MaxSignedKey+1)}.Marshal()); err == nil {
		t.Error("an oversized key accepted")
	}
	if _, err := UnmarshalGroupKeyView(GroupKeyView{Key: []byte("k"), Wrap: make([]byte, groupkey.MaxSignedWrap+1)}.Marshal()); err == nil {
		t.Error("an oversized wrap accepted")
	}
	if _, err := UnmarshalGroupKeyView(GroupKeyView{}.Marshal()); err == nil {
		t.Error("a key view without a key accepted")
	}
	var e wire.Enc
	e.Bytes([]byte("k"))
	e.U8(2)
	e.Bytes(nil)
	if _, err := UnmarshalGroupKeyView(e.Out()); err == nil {
		t.Error("a key view flag of 2 accepted")
	}
	var e2 wire.Enc
	e2.U32(0)
	e2.U8(2)
	if _, err := UnmarshalGroupGrantList(e2.Out()); err == nil {
		t.Error("a grant list More flag of 2 accepted")
	}
}

// TestGrantViewRewraps: the re-wraps of a GrantView are bounded and strict.
func TestGrantViewRewraps(t *testing.T) {
	v := grantViewSeed()
	v.RewrapRekey = 3
	v.Rewraps = [][]byte{[]byte("r1"), []byte("r2")}
	got, err := UnmarshalGrantView(v.Marshal())
	if err != nil || got.RewrapRekey != 3 || len(got.Rewraps) != 2 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	v.Rewraps = nil // a rekey with no re-wraps
	if _, err := UnmarshalGrantView(v.Marshal()); err == nil {
		t.Error("a re-wrap rekey without re-wraps accepted")
	}
	for name, rw := range map[string][][]byte{
		"too many":  make([][]byte, items.MaxShares+1),
		"oversized": {make([]byte, items.MaxSignedRewrap+1)},
		"empty":     {nil},
	} {
		if name == "too many" {
			for i := range rw {
				rw[i] = []byte{1}
			}
		}
		v.Rewraps = rw
		if _, err := UnmarshalGrantView(v.Marshal()); err == nil {
			t.Errorf("%s re-wraps accepted", name)
		}
	}
}

// ascending returns n distinct member ids in ascending order.
func ascending(n int) [][32]byte {
	out := make([][32]byte, n)
	for i := range out {
		out[i] = [32]byte{byte(i >> 8), byte(i)}
	}
	return out
}
