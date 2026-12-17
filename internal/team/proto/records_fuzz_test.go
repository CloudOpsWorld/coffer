package proto

import (
	"bytes"
	"reflect"
	"testing"

	"coffer/internal/team/chain"
)

func recordsSeeds() (ChainRecordsReq, ChainRecordList, ReportBody) {
	f := chain.Filter{By: chain.ByItem, Item: [16]byte{1}, Since: 5}
	leaves := []ChainLeaf{{Index: 2, Leaf: []byte("rec-2"), Proof: [][32]byte{{1}, {2}}}, {Index: 7, Leaf: []byte("rec-7")}}
	batches := []ReportBatch{
		{Index: 3, Alerts: []Alert{{Rule: RuleDecoy, Time: 9, Scope: "ops", Subject: [32]byte{4}, Item: [16]byte{1}, Count: 1, Note: "request", Chain: 3}}},
		{Index: 5, Gap: GapLost},
		{Index: 8, Overflow: map[uint8]uint32{RuleOffHours: 2, RuleRequestBurst: 1}},
	}
	l := ChainRecordList{Head: []byte("head"), Records: leaves, Batches: batches, More: true, Next: 9, NextSkip: 1}
	r := ReportBody{TeamID: [16]byte{6}, Requester: [32]byte{7}, Filter: f, Made: 11, Head: []byte("head"), Records: leaves, Batches: batches}
	return ChainRecordsReq{Filter: f, After: 3, Skip: 1}, l, r
}

func FuzzUnmarshalChainRecordsReq(f *testing.F) {
	q, _, _ := recordsSeeds()
	fuzzRoundTrip(f, [][]byte{q.Marshal(), ChainRecordsReq{Filter: chain.Filter{By: chain.ByScope, Scope: "db"}}.Marshal(), nil}, UnmarshalChainRecordsReq)
}

func FuzzUnmarshalChainRecordList(f *testing.F) {
	_, l, _ := recordsSeeds()
	fuzzRoundTrip(f, [][]byte{l.Marshal(), ChainRecordList{}.Marshal(), nil}, UnmarshalChainRecordList)
}

func FuzzUnmarshalReportBody(f *testing.F) {
	_, _, r := recordsSeeds()
	fuzzRoundTrip(f, [][]byte{r.Marshal(), ReportBody{Filter: chain.Filter{By: chain.ByScope}}.Marshal(), nil}, UnmarshalReportBody)
}

// TestChainRecordsCodec: the three messages round-trip; the request's cap
// is the largest filter, its cursor and skip; an unknown filter, a gap
// reason past GapChanged, a gap with alerts, an empty batch, record or
// batch indices out of order, an unknown overflow rule, a zero count,
// more than MaxChainPage records or alerts in a page, and trailing bytes
// are refused.
func TestChainRecordsCodec(t *testing.T) {
	q, l, r := recordsSeeds()
	if got, err := UnmarshalChainRecordsReq(q.Marshal()); err != nil || got != q {
		t.Fatalf("request: %+v %v", got, err)
	}
	// Equal up to nil and empty slices: the same encoding, and the parts.
	if got, err := UnmarshalChainRecordList(l.Marshal()); err != nil || !bytes.Equal(got.Marshal(), l.Marshal()) ||
		len(got.Records) != 2 || len(got.Batches) != 3 || !reflect.DeepEqual(got.Batches[0].Alerts, l.Batches[0].Alerts) ||
		!reflect.DeepEqual(got.Batches[2].Overflow, l.Batches[2].Overflow) || !got.More || got.Next != 9 || got.NextSkip != 1 {
		t.Fatalf("list: %+v %v", got, err)
	}
	if got, err := UnmarshalReportBody(r.Marshal()); err != nil || !bytes.Equal(got.Marshal(), r.Marshal()) ||
		got.TeamID != r.TeamID || got.Requester != r.Requester || got.Filter != r.Filter || got.Made != r.Made {
		t.Fatalf("body: %+v %v", got, err)
	}
	longest := ChainRecordsReq{Filter: chain.Filter{By: chain.ByScope, Scope: string(make([]byte, chain.MaxScope))}}
	if n, _ := MaxBody(TypeChainRecords); n != chain.MaxFilter+8+4 || len(longest.Marshal()) != n {
		t.Fatalf("request cap %d", n)
	}
	for name, q := range map[string]ChainRecordsReq{
		"by 0": {}, "by 4": {Filter: chain.Filter{By: 4}}, "no member": {Filter: chain.Filter{By: chain.ByMember}},
	} {
		if _, err := UnmarshalChainRecordsReq(q.Marshal()); err == nil {
			t.Errorf("request %s: accepted", name)
		}
	}
	bad := func(edit func(l *ChainRecordList)) []byte {
		_, c, _ := recordsSeeds()
		edit(&c)
		return c.Marshal()
	}
	full := make([]Alert, MaxChainPage+1)
	for i := range full {
		full[i] = Alert{Rule: RuleDecoy, Count: 1}
	}
	cases := map[string][]byte{
		"gap 3":            bad(func(l *ChainRecordList) { l.Batches[1].Gap = 3 }),
		"gap with alerts":  bad(func(l *ChainRecordList) { l.Batches[0].Gap = GapChanged }),
		"empty batch":      bad(func(l *ChainRecordList) { l.Batches[1].Gap = 0 }),
		"records order":    bad(func(l *ChainRecordList) { l.Records[1].Index = 2 }),
		"batches order":    bad(func(l *ChainRecordList) { l.Batches[2].Index = 5 }),
		"unknown rule":     bad(func(l *ChainRecordList) { l.Batches[2].Overflow = map[uint8]uint32{RuleLast + 1: 1} }),
		"too many alerts":  bad(func(l *ChainRecordList) { l.Batches[0].Alerts = full }),
		"alerts over page": bad(func(l *ChainRecordList) { l.Batches[0].Alerts, l.Batches[2].Alerts = full[:200], full[:57] }),
		"too many records": bad(func(l *ChainRecordList) {
			l.Records = nil
			for i := range MaxChainPage + 1 {
				l.Records = append(l.Records, ChainLeaf{Index: uint64(i)})
			}
		}),
		"trailing": append(bad(func(l *ChainRecordList) {}), 0),
	}
	// The page ends U8 more ‖ U64 next ‖ U32 skip (13 bytes), after the
	// last batch's last overflow count (4 bytes).
	more := bad(func(l *ChainRecordList) {})
	more[len(more)-13] = 2
	cases["more 2"] = more
	zero := bad(func(l *ChainRecordList) { l.Batches[2].Overflow = map[uint8]uint32{RuleOffHours: 2} })
	copy(zero[len(zero)-13-4:], []byte{0, 0, 0, 0})
	cases["zero count"] = zero
	for name, b := range cases {
		if _, err := UnmarshalChainRecordList(b); err == nil {
			t.Errorf("list %s: accepted", name)
		}
	}
	if _, err := UnmarshalReportBody(append(r.Marshal(), 0)); err == nil {
		t.Error("body with a trailing byte: accepted")
	}
}

// TestAlertMatches: an alert is selected by its item, its subject or its
// scope, and only at or after Since.
func TestAlertMatches(t *testing.T) {
	a := Alert{Time: 10, Scope: "ops", Subject: [32]byte{1}, Item: [16]byte{2}}
	for _, c := range []struct {
		f    chain.Filter
		want bool
	}{
		{chain.Filter{By: chain.ByItem, Item: [16]byte{2}}, true},
		{chain.Filter{By: chain.ByItem, Item: [16]byte{3}}, false},
		{chain.Filter{By: chain.ByMember, Member: [32]byte{1}}, true},
		{chain.Filter{By: chain.ByMember, Member: [32]byte{2}}, false},
		{chain.Filter{By: chain.ByScope, Scope: "ops"}, true},
		{chain.Filter{By: chain.ByScope, Scope: "ops", Since: 11}, false},
		{chain.Filter{By: chain.ByScope, Scope: "db"}, false},
	} {
		if AlertMatches(c.f, a) != c.want {
			t.Errorf("%+v: %v", c.f, !c.want)
		}
	}
}

func FuzzUnmarshalAuditEvent(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AuditEvent{Kind: "team-use", ItemID: [16]byte{1}, V: 2, Time: 3, Detail: "d"}.Marshal(), {2}, nil}, UnmarshalAuditEvent)
}
