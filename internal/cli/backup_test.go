package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/store"
)

func TestBackupVerifyRestoreAudit(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-123")
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	h.mustRun("backup", "--out", out)
	h.mustRun("backup", "verify", out)
	if !strings.Contains(h.out.String(), "generation") || !strings.Contains(h.out.String(), "fingerprint") {
		t.Errorf("backup verify output:\n%s", h.out.String())
	}
	// Recovery key with arbitrary whitespace / line breaks.
	h.secrets = []string{strings.ReplaceAll(rk, "-", " \r\n\t")}
	h.mustRun("backup", "verify", out, "--deep")
	h.secrets = []string{rk[:len(rk)-1] + flip(rk[len(rk)-1])}
	if code := h.run("backup", "verify", out, "--deep"); code != 1 || !strings.Contains(h.errb.String(), "checksum") {
		t.Errorf("bad checksum: exit %d, stderr %q", code, h.errb.String())
	}
	h.secrets = []string{"not a key"}
	if code := h.run("backup", "verify", out, "--deep"); code != 1 || !strings.Contains(h.errb.String(), "format") {
		t.Errorf("bad format: exit %d, stderr %q", code, h.errb.String())
	}

	h.mustRun("audit", "verify")
	h.mustRun("audit", "show", "--last", "3")
	if n := strings.Count(strings.TrimSpace(h.out.String()), "\n") + 1; n != 3 {
		t.Errorf("audit show --last 3 printed %d lines:\n%s", n, h.out.String())
	}
	if strings.Contains(h.out.String(), "tok-123") {
		t.Error("secret in audit show")
	}

	// Restore on a fresh machine (new home, new agent).
	h2 := newHarness(t)
	h2.secrets = []string{rk, testPass, testPass}
	h2.mustRun("restore", out)
	if !strings.Contains(h2.out.String()+h2.errb.String(), "rotate-recovery") {
		t.Errorf("restore does not prompt recovery-key rotation:\n%s%s", h2.out.String(), h2.errb.String())
	}
	if !strings.Contains(h2.errb.String(), "stopped the running agent") {
		t.Errorf("restore did not stop the running agent: %s", h2.errb.String())
	}
	h2.startAgent()
	h2.secrets = []string{testPass}
	h2.mustRun("unlock")
	h2.mustRun("get", "gh")
	if h2.out.String() != "tok-123" {
		t.Errorf("restored secret = %q", h2.out.String())
	}
	h2.auditVerifyClean()
	// Clean genesis: the first entry records the restore and its source.
	h2.mustRun("audit", "show", "--last", "50")
	first := strings.SplitN(h2.out.String(), "\n", 2)[0]
	if !strings.Contains(first, " restore ") || !strings.Contains(first, "source generation") ||
		!strings.Contains(first, "backup fingerprint") || !strings.Contains(first, "fake-hardware backend, hardware") {
		t.Errorf("first audit entry after restore: %q", first)
	}

	// Restoring again over the now-known vault needs --force.
	h2.mustRun("lock")
	h2.secrets = []string{rk, testPass, testPass}
	if code := h2.run("restore", out); code != 1 || !strings.Contains(h2.errb.String(), "--force") {
		t.Errorf("restore over existing vault: exit %d, stderr %q", code, h2.errb.String())
	}
	if len(h2.secrets) != 3 {
		t.Error("restore asked for secrets before refusing an existing vault")
	}
	h2.secrets = []string{rk, testPass, testPass}
	h2.mustRun("restore", out, "--force")
	h2.startAgent()
	h2.secrets = []string{testPass}
	h2.mustRun("unlock")
	h2.auditVerifyClean()

	// A plain restore over the vault file here is refused (R20: there is no
	// per-vault counter record any more; the existing file is what counts).
	h2.mustRun("lock")
	h2.mustRun("agent", "stop")
	h2.secrets = []string{rk, testPass, testPass}
	if code := h2.run("restore", out); code != 1 || !strings.Contains(h2.errb.String(), "a vault already exists") ||
		!strings.Contains(h2.errb.String(), "restore --force") {
		t.Errorf("restore over an existing vault: exit %d, stderr %q", code, h2.errb.String())
	}
}

// auditVerifyClean runs audit verify and requires no warning.
func (h *harness) auditVerifyClean() {
	h.t.Helper()
	h.mustRun("audit", "verify")
	if o := h.out.String(); strings.Contains(o, "WARNING") || !strings.Contains(o, "audit log OK") {
		h.t.Errorf("audit verify:\n%s", o)
	}
}

// A restore onto a machine whose audit.log belongs to another vault moves
// that log aside (not quarantined as tampered) and starts a clean log.
func TestRestoreMovesForeignLogAside(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	h.mustRun("backup", "--out", out)

	h2 := newHarness(t)
	h2.initUnlocked() // another vault's log on this machine...
	h2.mustRun("agent", "stop")
	vp, _ := store.VaultPath()
	if err := os.Remove(vp); err != nil { // ...without that vault
		t.Fatal(err)
	}
	h2.secrets = []string{rk, testPass, testPass}
	h2.mustRun("restore", out)
	if !strings.Contains(h2.out.String(), "moved aside to audit.log.before-restore-") {
		t.Errorf("restore output:\n%s", h2.out.String())
	}
	h2.startAgent()
	h2.secrets = []string{testPass}
	h2.mustRun("unlock")
	h2.auditVerifyClean()
}

// init records the vault's creation with its device protection as the first
// (keyed) audit entry, and unlock records the protection too.
func TestInitAuditsEnroll(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.mustRun("audit", "show", "--last", "50")
	lines := strings.Split(strings.TrimSpace(h.out.String()), "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], " enroll ") || !strings.Contains(lines[0], `method="fake-hardware backend, hardware; rollback counter soft (software)"`) ||
		strings.Contains(lines[0], "(unkeyed)") {
		t.Fatalf("first audit entry: %q", lines[0])
	}
	if !strings.Contains(lines[1], " unlock ") || !strings.Contains(lines[1], `method="fake-hardware backend, hardware; rollback counter soft (software)"`) {
		t.Fatalf("unlock entry: %q", lines[1])
	}
	h.auditVerifyClean()
}

func flip(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

// firstInitOutput returns what init printed (recorded by initUnlocked).
func (h *harness) firstInitOutput() string { return h.initOut }

func TestAuditVerifyTampered(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	lp, _ := store.LogPath()
	b, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"kind":"put"`), []byte(`"kind":"pux"`), 1)
	if err := os.WriteFile(lp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("audit", "verify"); code != 1 || !strings.Contains(strings.ToLower(h.errb.String()), "tamper") {
		t.Errorf("tampered log: exit %d, stderr %q", code, h.errb.String())
	}
}

// TestRestoreAuditFailureIsAnError: a restore that cannot be audited still
// completes and prints the summary and rotation prompt, but exits 1.
func TestRestoreAuditFailureIsAnError(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-123")
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	h.mustRun("backup", "--out", out)

	h2 := newHarness(t)
	lp, _ := store.LogPath()
	if err := os.Mkdir(lp, 0o700); err != nil { // the log cannot be opened
		t.Fatal(err)
	}
	h2.secrets = []string{rk, testPass, testPass}
	if code := h2.run("restore", out); code != 1 {
		t.Fatalf("restore with unwritable audit log: exit %d", code)
	}
	if !strings.Contains(h2.errb.String(), "restore completed but was NOT recorded in the audit log") {
		t.Errorf("stderr: %q", h2.errb.String())
	}
	if o := h2.out.String(); !strings.Contains(o, "Vault restored") || !strings.Contains(o, "rotate-recovery") {
		t.Errorf("summary / rotation prompt missing:\n%s", o)
	}
	vp, _ := store.VaultPath()
	if _, err := os.Stat(vp); err != nil {
		t.Errorf("restored vault missing: %v", err)
	}
}
