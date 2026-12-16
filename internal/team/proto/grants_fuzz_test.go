package proto

import (
	"bytes"
	"testing"

	"coffer/internal/team/items"
)

func grantViewSeed() GrantView {
	env := []items.Envelope{{To: [32]byte{7}, Box: make([]byte, items.EnvelopeBoxSize)}}
	return GrantView{ID: [16]byte{1}, Complete: true, Need: 2, Senders: [][32]byte{{3}},
		Request:   Reasoned{Signed: []byte("request"), Envelopes: env},
		Approvals: []Reasoned{{Signed: []byte("a1"), Envelopes: env}, {Signed: []byte("a2")}}}
}

func FuzzUnmarshalGrantView(f *testing.F) {
	noReq := grantViewSeed()
	noReq.Request = Reasoned{}
	withRewraps := grantViewSeed()
	withRewraps.RewrapRekey = 2
	withRewraps.Rewraps = [][]byte{[]byte("rewrap1"), []byte("rewrap2")}
	fuzzRoundTrip(f, [][]byte{grantViewSeed().Marshal(), noReq.Marshal(), withRewraps.Marshal(), nil}, UnmarshalGrantView)
}

func FuzzUnmarshalPendingGrants(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{
		PendingGrantList{Grants: []PendingGrant{{ID: [16]byte{1}, RequestID: [16]byte{6}, ItemID: [16]byte{2}, V: 3, Epoch: 4, Grantee: [32]byte{5}, Approvals: 1, NotAfter: 9}}}.Marshal(),
		PendingGrantList{Grants: []PendingGrant{{ID: [16]byte{1}, Group: [16]byte{8}, Approvals: 1}}}.Marshal(),
		PendingGrantList{}.Marshal(), nil,
	}, UnmarshalPendingGrants)
}

// TestGrantViewBounds: a GrantView round-trips; the largest one (MaxShares
// senders and approvals, each signed object at its cap, one envelope
// each) decodes and fits one frame, and so does a full PendingGrantList;
// no approvals, too many, or a bad flag are refused.
func TestGrantViewBounds(t *testing.T) {
	v := grantViewSeed()
	got, err := UnmarshalGrantView(v.Marshal())
	if err != nil || !bytes.Equal(got.Marshal(), v.Marshal()) {
		t.Fatalf("round trip: %v", err)
	}
	env := []items.Envelope{{To: [32]byte{7}, Box: make([]byte, items.EnvelopeBoxSize)}}
	big := GrantView{Need: items.MaxShares, Request: Reasoned{Signed: make([]byte, MaxBodyPostRequest), Envelopes: env}}
	for i := range items.MaxShares {
		big.Senders = append(big.Senders, [32]byte{byte(i)})
		big.Approvals = append(big.Approvals, Reasoned{Signed: make([]byte, MaxBodyPostApproval), Envelopes: env})
	}
	b := big.Marshal()
	if len(b) > MaxGrantView || MaxGrantView > MaxFrame-1024 {
		t.Fatalf("largest view %d, cap %d, frame %d", len(b), MaxGrantView, MaxFrame)
	}
	if _, err := UnmarshalGrantView(b); err != nil {
		t.Fatalf("largest view: %v", err)
	}
	for name, ss := range map[string][][32]byte{"unsorted": {{2}, {1}}, "duplicate": {{1}, {1}}} {
		v := grantViewSeed()
		v.Senders = ss
		if _, err := UnmarshalGrantView(v.Marshal()); err == nil {
			t.Errorf("%s senders accepted", name)
		}
	}
	var pl PendingGrantList
	for i := range MaxPendingGrants {
		pl.Grants = append(pl.Grants, PendingGrant{ID: [16]byte{byte(i >> 8), byte(i)}, Approvals: 1})
	}
	if pb := pl.Marshal(); len(pb) > MaxFrame-1024 {
		t.Fatalf("full pending list %d bytes", len(pb))
	} else if _, err := UnmarshalPendingGrants(pb); err != nil {
		t.Fatal(err)
	}
	pl.Grants = append(pl.Grants, PendingGrant{ID: [16]byte{0xff}})
	if _, err := UnmarshalPendingGrants(pl.Marshal()); err == nil {
		t.Fatal("a pending list over the cap decoded")
	}
	// Grant ids are unique and ascending (final review, T5 m-7).
	for name, ids := range map[string][][16]byte{"unsorted": {{2}, {1}}, "duplicate": {{1}, {1}}} {
		var l PendingGrantList
		for _, id := range ids {
			l.Grants = append(l.Grants, PendingGrant{ID: id, Approvals: 1})
		}
		if _, err := UnmarshalPendingGrants(l.Marshal()); err == nil {
			t.Errorf("%s pending grant ids accepted", name)
		}
	}
	none := v
	none.Approvals = nil
	if _, err := UnmarshalGrantView(none.Marshal()); err == nil {
		t.Fatal("a view without approvals decoded")
	}
	many := big
	many.Approvals = append(many.Approvals, many.Approvals[0])
	if _, err := UnmarshalGrantView(many.Marshal()); err == nil {
		t.Fatal("a view with too many approvals decoded")
	}
	bad := v.Marshal()
	bad[16] = 2 // the Complete flag
	if _, err := UnmarshalGrantView(bad); err == nil {
		t.Fatal("a bad Complete flag decoded")
	}
}
