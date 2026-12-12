package cli

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/hw"
)

// Final-review I3: a hardware lockout has its own exit code and keeps the
// wait text; an unusable device backend has its own message (not "the
// agent has no terminal").
func TestReportLockoutAndDeviceUnavailable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		want string
	}{
		{fmt.Errorf("%w: presence PIN: wait 10 min", agent.ErrLockedOut), ExitLockedOut, "wait 10 min"},
		{fmt.Errorf("%w: %w", hw.ErrUnavailable, &hw.LockoutError{RetryAfter: time.Minute}), ExitLockedOut, "try again in 1m0s"},
		{fmt.Errorf("%w: the tpm2 device backend cannot be used", agent.ErrDeviceUnavailable), ExitError, "device backend cannot be used"},
		{agent.ErrPresenceUnavailable, ExitNoPresence, "no terminal"},
		// C-09: an in-process backend error (pinentry missing, Hello
		// refusing, a TPM failure) is shown as it is, not as "the agent
		// has no terminal".
		{fmt.Errorf("pinentry: %w: no pinentry program found", hw.ErrUnavailable), ExitError, "no pinentry program found"},
		{fmt.Errorf("transfer: create the request's windows-hello key: %w", hw.ErrUnavailable), ExitError, "windows-hello key"},
	} {
		var errb bytes.Buffer
		e := &Env{Stderr: &errb}
		if got := report(e, "unlock", tc.err); got != tc.code || !strings.Contains(errb.String(), tc.want) {
			t.Fatalf("report(%v) = %d, %q; want %d, %q", tc.err, got, errb.String(), tc.code, tc.want)
		}
		if tc.code != ExitNoPresence && strings.Contains(errb.String(), "no terminal") {
			t.Fatalf("report(%v) blames the terminal: %q", tc.err, errb.String())
		}
	}
}
