package server

import "testing"

// SetEpochForTest makes epoch the current share epoch of version v of
// item for the rest of the test, as currentEpoch sees it (approvals and
// pending grants), without running a re-share.
func SetEpochForTest(t testing.TB, item [16]byte, v uint64, epoch uint32) {
	t.Helper()
	epochHook = func(i [16]byte, vv uint64) (uint32, bool) {
		if i == item && vv == v {
			return epoch, true
		}
		return 0, false
	}
	t.Cleanup(func() { epochHook = nil })
}
