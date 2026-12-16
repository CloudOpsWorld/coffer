package agent

import (
	"path/filepath"
	"testing"
)

func TestEnsureRunningExeRefusesRelativeOrMissing(t *testing.T) {
	t.Setenv("COFFER_HOME", t.TempDir()) // no agent listens there
	for _, exe := range []string{"coffer.exe", filepath.Join(t.TempDir(), "coffer.exe")} {
		if _, err := EnsureRunningExe(nil, exe); err == nil {
			t.Fatalf("%q: an agent was started from a relative or missing executable", exe)
		}
	}
}
