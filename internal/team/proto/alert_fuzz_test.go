package proto

import "testing"

func FuzzUnmarshalAlert(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{testAlert().Marshal(), Alert{Rule: RuleStuckTier}.Marshal(), nil}, UnmarshalAlert)
}

func FuzzUnmarshalAlertBatch(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{AlertBatch{High: 3, Carried: 1, Alerts: []Alert{testAlert()}}.Marshal(), AlertBatch{}.Marshal(), nil},
		UnmarshalAlertBatch)
}
