package cli

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"coffer/internal/agent"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// recNone is a passphrase-only backend under its own name that counts
// deletions of its (dummy) device keys.
type recNone struct {
	hw.Backend
	deleted atomic.Int32
}

func (r *recNone) Name() string        { return "rec-none-cli" }
func (r *recNone) Delete([]byte) error { r.deleted.Add(1); return nil }

// `coffer device upgrade`: a vault made with the software fallback moves to
// the (fake) hardware backend of the agent: status suggests it, the
// current passphrase is required, the old device key is deleted and the
// move is audited from → to.
func TestDeviceUpgrade(t *testing.T) {
	old := &recNone{Backend: soft.NewNone()}
	hw.Register(old.Name(), func(string) (hw.Backend, error) { return old, nil })
	h := newHarness(t)
	h.selOpt = func(s *hw.Selection) { s.Backend, s.Fallback = old, nil } // init as with no hardware
	h.initUnlocked()
	h.selOpt = nil

	h.mustRun("status")
	if out := h.out.String(); !strings.Contains(out, "protection: rec-none-cli backend, passphrase-only (weak)") ||
		!strings.Contains(out, "run `coffer device upgrade`") {
		t.Fatalf("status before the upgrade:\n%s", out)
	}

	h.secrets = []string{"not the passphrase"}
	if code := h.run("device", "upgrade"); code == 0 || !strings.Contains(h.errb.String(), "wrong passphrase") {
		t.Fatalf("wrong passphrase: exit %d, %s", code, h.errb.String())
	}
	h.presence.deny.Store(true)
	h.secrets = []string{testPass}
	if code := h.run("device", "upgrade"); code != ExitDenied {
		t.Fatalf("denied presence: exit %d, %s", code, h.errb.String())
	}
	h.presence.deny.Store(false)
	if old.deleted.Load() != 0 {
		t.Fatal("a refused upgrade deleted the old device key")
	}
	if code := h.run("device"); code != ExitUsage {
		t.Fatalf("`coffer device`: exit %d", code)
	}

	h.secrets = []string{testPass}
	h.mustRun("device", "upgrade")
	if !strings.Contains(h.errb.String(), "now protected by fake-hardware backend, hardware") {
		t.Fatalf("upgrade output: %s", h.errb.String())
	}
	if n := old.deleted.Load(); n != 1 {
		t.Fatalf("old device key deleted %d times, want 1", n)
	}
	h.mustRun("audit", "show", "--last", "1")
	if out := h.out.String(); !strings.Contains(out, " device-upgrade ") ||
		!strings.Contains(out, `method="from rec-none-cli backend, passphrase-only (weak) to fake-hardware backend, hardware"`) {
		t.Fatalf("audit entry: %s", out)
	}
	h.mustRun("status")
	if out := h.out.String(); strings.Contains(out, "device upgrade") || strings.Contains(out, "WARNING") {
		t.Fatalf("status after the upgrade:\n%s", out)
	}
	h.secrets = []string{testPass}
	if code := h.run("device", "upgrade"); code == 0 || !strings.Contains(h.errb.String(), "already uses") {
		t.Fatalf("second upgrade: exit %d, %s", code, h.errb.String())
	}
	// It survives a lock and an unlock with the new device key.
	h.mustRun("lock")
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	h.auditVerifyClean()
}

// status prints the agent's device backend, presence, counter and every
// fallback; with no agent, this process's own selection (and its hint).
func TestStatusShowsBackendPresenceCounter(t *testing.T) {
	h := newHarness(t)
	h.serverOpt = func(s *agent.Server) {}
	h.initUnlocked()
	h.mustRun("status")
	out := h.out.String()
	for _, want := range []string{"device: fake-hardware, hardware", "presence: ", "counter: soft (software)",
		"protection: fake-hardware backend, hardware"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}

	// No agent: the local selection, with its fallbacks and hint.
	e := h.env()
	e.Running = func() (*agent.Client, error) { return nil, errors.New("no agent") }
	h.selOpt = func(s *hw.Selection) {
		s.Backend, s.PresenceName = soft.NewNone(), "terminal prompt (the agent's own terminal)"
		s.Notes = []string{"device key: the TPM is not available (test)"}
		s.Hint = "add yourself to group tss"
	}
	h.out.Reset()
	if code := Run([]string{"status"}, e); code != 0 {
		t.Fatalf("status without an agent: exit %d", code)
	}
	out = h.out.String()
	for _, want := range []string{"agent:  not running", "device: none, passphrase-only (weak)", "presence: terminal prompt",
		"counter: soft (software)", "fallback: device key: the TPM is not available (test)", "hint:   add yourself to group tss"} {
		if !strings.Contains(out, want) {
			t.Errorf("status (no agent) lacks %q:\n%s", want, out)
		}
	}
}
