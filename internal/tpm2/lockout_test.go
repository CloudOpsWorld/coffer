package tpm2

import (
	"testing"
	"time"
)

// Audit D-08: the TPM's own rules (reference CheckLockedOut,
// IncrementLockout, DASelfHeal): failedTries >= maxTries locks out; a
// lockoutInterval of 0 disables DA (failures are not counted and the
// counter is cleared), so a leftover counter is no lockout; maxTries 0
// locks out every DA-protected object for good, which no wait ends.
func TestLockoutStatusRules(t *testing.T) {
	const h = time.Hour
	for _, c := range []struct {
		name               string
		st                 LockoutStatus
		locked, permanent  bool
		retry              time.Duration
	}{
		{"below", LockoutStatus{Counter: 2, MaxTries: 3, Interval: h}, false, false, 0},
		{"at max", LockoutStatus{Counter: 3, MaxTries: 3, Interval: h}, true, false, h},
		{"DA disabled, leftover counter", LockoutStatus{Counter: 5, MaxTries: 3, Interval: 0}, false, false, 0},
		{"maxTries 0", LockoutStatus{Counter: 0, MaxTries: 0, Interval: h}, true, true, 0},
		{"maxTries 0, DA disabled", LockoutStatus{Counter: 0, MaxTries: 0, Interval: 0}, true, true, 0},
	} {
		if got := c.st.LockedOut(); got != c.locked {
			t.Errorf("%s: LockedOut %v", c.name, got)
		}
		if got := c.st.Permanent(); got != c.permanent {
			t.Errorf("%s: Permanent %v", c.name, got)
		}
		if got := c.st.RetryAfter(); got != c.retry {
			t.Errorf("%s: RetryAfter %v", c.name, got)
		}
	}
}
