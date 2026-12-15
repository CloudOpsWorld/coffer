package proto

import (
	"bytes"
	"errors"
	"testing"

	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

func jobListSeed() JobList {
	return JobList{Jobs: []Job{
		{From: []byte("from"), To: []byte("to"), Senders: [][32]byte{{1}, {2}}, MustDerive: true},
		{From: []byte("f"), To: []byte("t"), MustSend: true},
	}, More: true}
}

func FuzzUnmarshalJobList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{jobListSeed().Marshal(), JobList{}.Marshal(), nil}, UnmarshalJobList)
}

func FuzzUnmarshalSubShareList(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{SubShareList{Signed: [][]byte{[]byte("a"), []byte("bc")}}.Marshal(), SubShareList{}.Marshal(), nil},
		UnmarshalSubShareList)
}

func FuzzUnmarshalGetSubShares(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{GetSubShares{ItemID: [16]byte{1}, V: 2, Epoch: 3}.Marshal(), nil}, UnmarshalGetSubShares)
}

// TestReshareBounds: the re-share messages are strict, their caps hold
// the largest objects, and over-long lists, unsorted or duplicate
// senders, empty defs or sub-shares and bad flags are refused.
func TestReshareBounds(t *testing.T) {
	for typ, want := range map[uint16]int{
		TypeReshareJobs:   0,
		TypePostSubShares: 4 + items.MaxShares*(4+items.MaxSignedSubShare),
		TypeGetSubShares:  28,
		TypePostShare:     4 + items.MaxSignedShare,
	} {
		if n, ok := MaxBody(typ); !ok || n != want {
			t.Errorf("type %d: cap %d %v, want %d", typ, n, ok, want)
		}
	}

	// The largest SubShareList fits its cap and decodes; one more is refused.
	max := make([][]byte, items.MaxShares)
	for i := range max {
		max[i] = bytes.Repeat([]byte{byte(i + 1)}, items.MaxSignedSubShare)
	}
	enc := SubShareList{Signed: max}.Marshal()
	if n, _ := MaxBody(TypePostSubShares); len(enc) != n {
		t.Fatalf("largest SubShareList %d bytes, cap %d", len(enc), n)
	}
	if _, err := UnmarshalSubShareList(enc); err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalSubShareList(SubShareList{Signed: append(max, []byte("x"))}.Marshal()); err == nil {
		t.Error("MaxShares+1 sub-shares accepted")
	}
	long := SubShareList{Signed: [][]byte{bytes.Repeat([]byte{1}, items.MaxSignedSubShare+1)}}.Marshal()
	if _, err := UnmarshalSubShareList(long); err == nil {
		t.Error("over-long sub-share accepted")
	}
	if _, err := UnmarshalSubShareList(SubShareList{Signed: [][]byte{{}}}.Marshal()); err == nil {
		t.Error("empty sub-share accepted")
	}

	// A PostShare Blob of the largest signed record fits its cap.
	blob := Blob{Data: make([]byte, items.MaxSignedShare)}.Marshal()
	if n, _ := MaxBody(TypePostShare); len(blob) > n {
		t.Fatalf("PostShare blob %d over cap %d", len(blob), n)
	}
	if _, err := UnmarshalBlob(blob, items.MaxSignedShare); err != nil {
		t.Fatal(err)
	}

	// A job of the largest defs and MaxShares senders decodes.
	senders := make([][32]byte, items.MaxShares)
	for i := range senders {
		senders[i][0], senders[i][1] = byte(i>>8), byte(i)
	}
	big := Job{From: make([]byte, items.MaxShareDef), To: make([]byte, items.MaxShareDef), Senders: senders, MustDerive: true}
	if _, err := UnmarshalJobList(JobList{Jobs: []Job{big}}.Marshal()); err != nil {
		t.Fatal(err)
	}
	bad := map[string]JobList{
		"too many senders":  {Jobs: []Job{{From: []byte("f"), To: []byte("t"), Senders: append(senders, [32]byte{0xff})}}},
		"unsorted senders":  {Jobs: []Job{{From: []byte("f"), To: []byte("t"), Senders: [][32]byte{{2}, {1}}}}},
		"duplicate senders": {Jobs: []Job{{From: []byte("f"), To: []byte("t"), Senders: [][32]byte{{1}, {1}}}}},
		"empty from":        {Jobs: []Job{{To: []byte("t")}}},
		"empty to":          {Jobs: []Job{{From: []byte("f")}}},
		"over-long def":     {Jobs: []Job{{From: make([]byte, items.MaxShareDef+1), To: []byte("t")}}},
	}
	for name, l := range bad {
		if _, err := UnmarshalJobList(l.Marshal()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, at := range []int{1, 2} { // More, then MustDerive of the last job
		flag := jobListSeed().Marshal()
		flag[len(flag)-at] = 2
		if _, err := UnmarshalJobList(flag); err == nil {
			t.Errorf("bad flag %d from the end accepted", at)
		}
	}
	if l, err := UnmarshalJobList(jobListSeed().Marshal()); err != nil || !l.More || len(l.Jobs) != 2 {
		t.Errorf("More lost: %+v %v", l, err)
	}
	if n := big.Size(); n != maxJob || len(JobList{Jobs: []Job{big}}.Marshal()) != JobListOverhead+n {
		t.Errorf("Job.Size %d, maxJob %d", n, maxJob)
	}
	var e wire.Enc
	e.U32(MaxJobs + 1)
	if _, err := UnmarshalJobList(e.Out()); !errors.Is(err, wire.ErrTooLong) {
		t.Errorf("MaxJobs+1 jobs: %v", err)
	}
}
