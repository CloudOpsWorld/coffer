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

// SetStoreFailForTest sets storeFail (nil clears it) for s's requests,
// cleared again when the test ends: the server's tests in package
// server_test (real clients on loopback) inject a crash with it. It takes
// s.mu, which every request holds while it reads storeFail, so a request
// served on another goroutine sees the change in order (-race).
func SetStoreFailForTest(t testing.TB, s *Server, f func(op string) bool) {
	t.Helper()
	s.mu.Lock()
	storeFail = f
	s.mu.Unlock()
	t.Cleanup(func() {
		s.mu.Lock()
		storeFail = nil
		s.mu.Unlock()
	})
}
