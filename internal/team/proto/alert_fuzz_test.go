package proto

import "testing"

func FuzzUnmarshalAlert(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{testAlert().Marshal(), Alert{Rule: RuleStuckTier}.Marshal(), nil}, UnmarshalAlert)
}
