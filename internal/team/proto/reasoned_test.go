package proto

import (
	"bytes"
	"testing"

	"coffer/internal/team/items"
)

func envelope(to byte) items.Envelope {
	return items.Envelope{To: [32]byte{to}, Box: bytes.Repeat([]byte{to}, items.EnvelopeBoxSize)}
}

// TestReasonedCaps (R40a): a Reasoned round-trips; the request body cap
// fits the largest signed request plus MaxEnvelopes envelopes; a mail
// (one envelope) is far inside MaxMailBody; more envelopes than allowed,
// a duplicate recipient or an empty signed part are refused.
func TestReasonedCaps(t *testing.T) {
	var all []items.Envelope
	for i := range items.MaxEnvelopes {
		all = append(all, envelope(byte(i)))
	}
	big := Reasoned{Signed: make([]byte, MaxBodyPostRequest), Envelopes: all}
	b := big.Marshal()
	if n, _ := MaxBody(TypePostRequest); len(b) > n {
		t.Fatalf("largest PostRequest %d > cap %d", len(b), n)
	}
	got, err := UnmarshalReasoned(b, MaxBodyPostRequest, items.MaxEnvelopes)
	if err != nil || !bytes.Equal(got.Marshal(), b) {
		t.Fatalf("round trip: %v", err)
	}
	mail := Reasoned{Signed: make([]byte, MaxBodyPostApproval), Envelopes: all[:1]}.Marshal()
	if len(mail) > MaxMailBody {
		t.Fatalf("largest mail %d > MaxMailBody %d", len(mail), MaxMailBody)
	}
	for name, c := range map[string]struct {
		b   []byte
		max int
	}{
		"two envelopes in a mail": {Reasoned{Signed: []byte{1}, Envelopes: all[:2]}.Marshal(), 1},
		"66 envelopes":            {Reasoned{Signed: []byte{1}, Envelopes: append(all, envelope(0xff))}.Marshal(), items.MaxEnvelopes},
		"duplicate":               {Reasoned{Signed: []byte{1}, Envelopes: []items.Envelope{all[0], all[0]}}.Marshal(), items.MaxEnvelopes},
		"empty signed":            {Reasoned{}.Marshal(), items.MaxEnvelopes},
	} {
		if _, err := UnmarshalReasoned(c.b, MaxBodyPostRequest, c.max); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func FuzzUnmarshalReasoned(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{Reasoned{Signed: []byte{1}, Envelopes: []items.Envelope{envelope(1)}}.Marshal()},
		func(b []byte) (Reasoned, error) { return UnmarshalReasoned(b, MaxBodyPostApproval, items.MaxEnvelopes) })
}

// TestBodyCapsHoldLargestSigned (final review I-1): the request and
// approval body caps hold the largest signed request and approval, the
// reason's key commitment included (the caps are unchanged).
func TestBodyCapsHoldLargestSigned(t *testing.T) {
	if items.MaxSignedRequest > MaxBodyPostRequest || items.MaxSignedApproval > MaxBodyPostApproval {
		t.Fatalf("request %d (cap %d), approval %d (cap %d)", items.MaxSignedRequest, MaxBodyPostRequest, items.MaxSignedApproval, MaxBodyPostApproval)
	}
	t.Logf("largest signed request %d of %d, approval %d of %d", items.MaxSignedRequest, MaxBodyPostRequest, items.MaxSignedApproval, MaxBodyPostApproval)
}
