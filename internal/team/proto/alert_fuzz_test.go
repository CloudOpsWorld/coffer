package proto

import "testing"

func FuzzUnmarshalAlert(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{testAlert().Marshal(), Alert{Rule: RuleStuckTier}.Marshal(), nil}, UnmarshalAlert)
}

func FuzzUnmarshalAlertBatch(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AlertBatch{High: 3, Carried: 1, Alerts: []Alert{testAlert()}, Overflow: map[uint8]uint32{1: 2}}.Marshal(), AlertBatch{}.Marshal(), nil},
		UnmarshalAlertBatch)
}

func FuzzUnmarshalAlertBatchRecord(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AlertBatchRecord{High: 3, Carried: 1, Digest: [32]byte{1}}.Marshal(), nil}, UnmarshalAlertBatchRecord)
}
