package client

import (
	"bytes"
	"testing"
)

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

// FuzzDecodeReceipts: the receipts decoder (vault contents, bounded
// anyway) never panics, and what it accepts re-encodes to the same bytes.
func FuzzDecodeReceipts(f *testing.F) {
	f.Add(EncodeReceipts([]Receipt{{Index: 1, Kind: 8, Digest: [32]byte{1}, Made: 2}, {Index: 3, Kind: 1, Item: [16]byte{4}, V: 5}}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		rs, err := DecodeReceipts(b)
		if err != nil {
			return
		}
		if len(b) > 0 && !bytes.Equal(EncodeReceipts(rs), b) {
			t.Fatal("re-encoding differs")
		}
	})
}
