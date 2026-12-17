//go:build testhooks

package store

// SetPendingCapForTest sets the pending-grant cap to n, for tests of other
// packages that would otherwise store MaxPendingGrants grants to reach it,
// and returns a func restoring the cap. Built only with the testhooks tag.
func SetPendingCapForTest(n int) (restore func()) {
	old := pendingCap
	pendingCap = n
	return func() { pendingCap = old }
}
