//go:build testhooks

package client

import "coffer/internal/team/teamlog"

// SetPendingChangesCapForTest sets the cap on the membership changes kept
// for the agent's audit (MaxPendingChanges) to n, for tests of other
// packages that would otherwise apply MaxPendingChanges changes to reach
// it, and returns a func restoring the cap. Built only with the testhooks
// tag.
func SetPendingChangesCapForTest(n int) (restore func()) {
	old := pendingChangesCap.Swap(int64(n))
	return func() { pendingChangesCap.Store(old) }
}

// ForgetRolesForTest drops the client's role history, as a client whose
// state was loaded without it: a setting signed at a size it no longer
// covers verifies with NoHistory. Built only with the testhooks tag.
func (c *Client) ForgetRolesForTest() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roles = teamlog.RoleHistory{}
}
