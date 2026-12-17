//go:build testhooks

package client

// SetPendingChangesCapForTest sets the cap on the membership changes kept
// for the agent's audit (MaxPendingChanges) to n, for tests of other
// packages that would otherwise apply MaxPendingChanges changes to reach
// it, and returns a func restoring the cap. Built only with the testhooks
// tag.
func SetPendingChangesCapForTest(n int) (restore func()) {
	old := pendingChangesCap
	pendingChangesCap = n
	return func() { pendingChangesCap = old }
}
