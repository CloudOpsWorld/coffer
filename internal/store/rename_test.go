package store

import (
	"errors"
	"testing"
	"time"
)

var errBusyFile = errors.New("busy")

// A transient failure is retried with backoff until it clears; the total
// wait is bounded; other errors are returned at once.
func TestRenameRetry(t *testing.T) {
	transient := func(err error) bool { return errors.Is(err, errBusyFile) }
	var slept time.Duration
	sleep := func(d time.Duration) { slept += d }

	calls := 0
	flaky := func(_, _ string) error {
		calls++
		if calls < 4 {
			return errBusyFile
		}
		return nil
	}
	if err := renameRetry(flaky, sleep, transient, "a", "b"); err != nil || calls != 4 {
		t.Fatalf("flaky rename: err %v after %d calls, want success on the 4th", err, calls)
	}

	calls, slept = 0, 0
	stuck := func(_, _ string) error { calls++; return errBusyFile }
	if err := renameRetry(stuck, sleep, transient, "a", "b"); !errors.Is(err, errBusyFile) {
		t.Fatalf("stuck rename: %v", err)
	}
	if slept != renameBudget || calls < 5 {
		t.Fatalf("stuck rename: slept %v over %d calls, want exactly the %v budget", slept, calls, renameBudget)
	}

	calls = 0
	other := errors.New("no such file")
	failing := func(_, _ string) error { calls++; return other }
	if err := renameRetry(failing, sleep, transient, "a", "b"); err != other || calls != 1 {
		t.Fatalf("non-transient error: %v after %d calls, want it at once", err, calls)
	}
}
