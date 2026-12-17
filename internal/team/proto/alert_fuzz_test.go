package proto

import "testing"

func FuzzUnmarshalAlert(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{testAlert().Marshal(), Alert{Rule: RuleStuckTier}.Marshal(), nil}, UnmarshalAlert)
}

func FuzzUnmarshalAlertBatch(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AlertBatch{High: 3, Carried: 1, Alerts: []Alert{testAlert()}, Overflow: map[uint8]uint32{1: 2}, Seed: [32]byte{7}}.Marshal(), AlertBatch{}.Marshal(),
		AlertBatch{Alerts: []Alert{testAlert(), testAlert()}, Exclude: [][][32]byte{nil, {{1}, {2}}}}.Marshal(), nil},
		UnmarshalAlertBatch)
}

func FuzzUnmarshalAlertBatchRecord(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AlertBatchRecord{High: 3, Digest: [32]byte{1}}.Marshal(), nil}, UnmarshalAlertBatchRecord)
}
