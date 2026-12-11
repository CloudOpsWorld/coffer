package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"coffer/internal/agent"
	"coffer/internal/store"
)

func TestStatusShowsSSHState(t *testing.T) {
	h := newHarness(t) // test agent: no SSH endpoint configured
	h.mustRun("status")
	if !strings.Contains(h.out.String(), "ssh:    off (not configured; see agent.log)") {
		t.Errorf("status without SSH:\n%s", h.out.String())
	}

	h2 := newHarness(t)
	h2.mustRun("agent", "stop")
	h2.serverOpt = func(s *agent.Server) { s.NoSSH, s.NoSSHReason = true, "SSH endpoint held by another process" }
	h2.startAgent()
	h2.mustRun("status")
	if !strings.Contains(h2.out.String(), "ssh:    off (SSH endpoint held by another process; see agent.log)") {
		t.Errorf("status with NoSSHReason:\n%s", h2.out.String())
	}

	h3 := newHarness(t)
	h3.mustRun("agent", "stop")
	h3.serverOpt = func(s *agent.Server) { s.NoSSH = true }
	h3.startAgent()
	h3.mustRun("status")
	if !strings.Contains(h3.out.String(), "ssh:    off (disabled (--no-ssh); see agent.log)") {
		t.Errorf("status with NoSSH:\n%s", h3.out.String())
	}
}

func TestInitUnconfirmedDiscardsVaultAndDeviceKey(t *testing.T) {
	h := newHarness(t)
	wrong := "ZZZZ-not-it"
	h.confirm = &wrong
	h.secrets = []string{testPass, testPass}
	if code := h.run("init"); code != 1 {
		t.Fatalf("init with wrong confirmation: exit %d", code)
	}
	if !strings.Contains(h.errb.String(), "device key were discarded") {
		t.Errorf("stderr: %q", h.errb.String())
	}
	vp, _ := store.VaultPath()
	if _, err := os.Stat(vp); !os.IsNotExist(err) {
		t.Errorf("vault file left behind: %v", err)
	}
	if calls := h.be.Calls(); !slices.Contains(calls, "Delete") {
		t.Errorf("device key not deleted; backend calls %v", calls)
	}
	// A fresh init works afterwards.
	h.confirm = nil
	h.secrets = []string{testPass, testPass}
	h.mustRun("init")
}

func TestAgentStopRecordsShutdownWhileLocked(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.mustRun("lock")
	h.mustRun("agent", "stop")
	if !strings.Contains(h.errb.String(), "stopped the running agent") {
		t.Errorf("agent stop: %q", h.errb.String())
	}
	lp, _ := store.LogPath()
	b, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"method":"shutdown (vault already locked)"`) {
		t.Errorf("no unkeyed shutdown event in the log:\n%s", b)
	}
	// The log was closed by the agent: it can be renamed (Windows) now.
	if err := os.Rename(lp, lp+".moved"); err != nil {
		t.Errorf("audit log still held open after shutdown: %v", err)
	}
	h.mustRun("agent", "stop") // nothing running: still exit 0
}

// A second agent for the same data directory does not start: an
// auto-started one leaves quietly (exit 0), a foreground one fails.
func TestSecondAgentDoesNotStart(t *testing.T) {
	h := newHarness(t)
	dir, err := store.Dir()
	if err != nil {
		t.Fatal(err)
	}
	release, err := store.Lock(filepath.Join(dir, "agent"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if code := h.run("agent", "--spawned"); code != 0 || !strings.Contains(h.errb.String(), "already runs") {
		t.Fatalf("second spawned agent: exit %d, stderr %q", code, h.errb.String())
	}
	if code := h.run("agent"); code != 1 || !strings.Contains(h.errb.String(), "already runs") {
		t.Fatalf("second foreground agent: exit %d, stderr %q", code, h.errb.String())
	}
}
