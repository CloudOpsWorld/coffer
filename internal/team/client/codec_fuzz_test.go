package client

import "testing"

// FuzzUnmarshalInbox: the inbox decoder (vault contents, but bounded
// anyway) never panics, and what it accepts re-encodes and decodes.
func FuzzUnmarshalInbox(f *testing.F) {
	f.Add(Inbox{Requests: [][]byte{{1}}, Joins: [][]byte{{2}}, Alarms: [][]byte{{3}}}.Marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		in, err := UnmarshalInbox(b)
		if err != nil {
			return
		}
		if _, err := UnmarshalInbox(in.Marshal()); err != nil {
			t.Fatalf("re-encoding does not decode: %v", err)
		}
	})
}

// FuzzUnmarshalNames: likewise for the names kept in the vault.
func FuzzUnmarshalNames(f *testing.F) {
	f.Add(EncodeNames(map[[16]byte]string{{1}: "db"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := UnmarshalNames(b)
		if err != nil {
			return
		}
		if _, err := UnmarshalNames(EncodeNames(m)); err != nil {
			t.Fatalf("re-encoding does not decode: %v", err)
		}
	})
}
