package cli

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/crypto/recovery"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// replacedFiles lists the <vault>.replaced-* files next to vp.
func replacedFiles(t *testing.T, vp string) []string {
	t.Helper()
	m, err := filepath.Glob(vp + ".replaced-*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// restore --force over a DIFFERENT vault is refused (nothing asked, nothing
// changed) unless --replace-different-vault is given; then the other vault
// is moved aside, not overwritten.
func TestRestoreForceDifferentVault(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-A")
	out := filepath.Join(t.TempDir(), "a.cofferbak")
	h.mustRun("backup", "--out", out)

	h2 := newHarness(t) // another machine with its own vault B
	h2.initUnlocked()
	vp, _ := store.VaultPath()
	before, err := os.ReadFile(vp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vp+".orig-check", before, 0o600); err != nil {
		t.Fatal(err)
	}
	h2.secrets = []string{rk, testPass, testPass}
	if code := h2.run("restore", "--force", out); code != 1 || !strings.Contains(h2.errb.String(), "DIFFERENT vault") ||
		!strings.Contains(h2.errb.String(), "--replace-different-vault") {
		t.Fatalf("restore --force over another vault: exit %d, stderr %q", code, h2.errb.String())
	}
	if len(h2.secrets) != 3 {
		t.Error("secrets were asked before refusing")
	}
	if after, _ := os.ReadFile(vp); !bytes.Equal(before, after) || len(replacedFiles(t, vp)) != 0 {
		t.Fatal("the other vault was touched")
	}
	h2.mustRun("status") // the agent still runs: it was not stopped
	if !strings.Contains(h2.out.String(), "agent:  running") {
		t.Errorf("agent stopped by a refused restore:\n%s", h2.out.String())
	}

	h2.secrets = []string{rk, testPass, testPass}
	h2.mustRun("restore", "--force", "--replace-different-vault", out)
	rep := replacedFiles(t, vp)
	if len(rep) != 1 || !strings.Contains(h2.out.String(), "moved aside to "+filepath.Base(rep[0])) {
		t.Fatalf("replaced files %v; output:\n%s", rep, h2.out.String())
	}
	// R20: one counter per machine, so the moved-aside file of the other
	// vault is one step behind and refused here too; the output says so.
	if !strings.Contains(h2.out.String(), "kept for inspection; this machine will refuse to open it again") ||
		strings.Contains(h2.out.String(), "(not deleted)") {
		t.Errorf("moved-aside vault message:\n%s", h2.out.String())
	}
	if fileVaultID(t, rep[0]) != fileVaultID(t, vp+".orig-check") {
		t.Fatal("the moved-aside file is not the previous vault")
	}
	h2.startAgent()
	h2.secrets = []string{testPass}
	h2.mustRun("unlock")
	h2.mustRun("get", "gh")
	if h2.out.String() != "tok-A" {
		t.Fatalf("restored secret %q", h2.out.String())
	}
}

func fileVaultID(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(fi.VaultID)
}

// restore --force over the same vault moves the current file aside; a
// failed restore (wrong recovery key) puts it back.
func TestRestoreForceSameVaultMovesAside(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-1")
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	h.mustRun("backup", "--out", out)
	vp, _ := store.VaultPath()

	h.mustRun("agent", "stop")        // its lock event would change the file
	other, err := recovery.Generate() // well-formed, but not this vault's key
	if err != nil {
		t.Fatal(err)
	}
	h.secrets = []string{other.String(), testPass, testPass}
	other.Wipe()
	before, _ := os.ReadFile(vp)
	if code := h.run("restore", "--force", out); code != 1 {
		t.Fatalf("restore with a wrong recovery key: exit %d", code)
	}
	if !strings.Contains(h.errb.String(), "wrong recovery key") {
		t.Fatalf("wrong key: stderr %q (the restore must fail after the vault was moved aside)", h.errb.String())
	}
	if after, err := os.ReadFile(vp); err != nil || !bytes.Equal(before, after) || len(replacedFiles(t, vp)) != 0 {
		t.Fatalf("failed restore did not leave the vault in place (err %v, replaced %v)", err, replacedFiles(t, vp))
	}

	h.secrets = []string{rk, testPass, testPass}
	h.mustRun("restore", "--force", out)
	if rep := replacedFiles(t, vp); len(rep) != 1 {
		t.Fatalf("replaced files %v", rep)
	}
	// This vault's own log verified against the restored anchor: it is
	// continued (no genesis, no warning), ending with the restore entry.
	if strings.Contains(h.out.String(), "a new log starts here") {
		t.Errorf("own verifying log was not continued:\n%s", h.out.String())
	}
	h.startAgent()
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	h.auditVerifyClean()
	h.mustRun("audit", "show", "--last", "50")
	all := h.out.String()
	if !strings.Contains(all, " enroll ") || !strings.Contains(all, " restore ") {
		t.Errorf("continued log lacks the original enroll or the restore entry:\n%s", all)
	}
}

// A restore over this vault's own audit log that was tampered with does not
// erase the evidence: the log is quarantined and rebased (with a warning),
// and `audit verify` keeps warning, as after an unlock.
func TestRestoreTamperedOwnLogStaysVisible(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-1")
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	h.mustRun("backup", "--out", out)
	h.mustRun("agent", "stop")
	lp, _ := store.LogPath()
	b, err := os.ReadFile(lp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp, bytes.Replace(b, []byte(`"kind":"put"`), []byte(`"kind":"pux"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	h.secrets = []string{rk, testPass, testPass}
	h.mustRun("restore", "--force", out)
	if !strings.Contains(h.errb.String(), "failed verification") {
		t.Fatalf("no tamper warning on restore:\n%s", h.errb.String())
	}
	if m, _ := filepath.Glob(lp + ".before-restore-*"); len(m) != 0 {
		t.Fatalf("own tampered log silently moved aside: %v", m)
	}
	h.startAgent()
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	h.mustRun("audit", "verify")
	if !strings.Contains(h.out.String(), "WARNING: this log was rebased") {
		t.Fatalf("audit verify after restoring over a tampered log:\n%s", h.out.String())
	}
}

// M-new-2: after a same-vault restore --force, this machine's rollback
// counter has moved past the moved-aside file's generation, so it refuses
// to open that file. The output says so instead of implying it is usable.
func TestForceRestoreSameVaultMessage(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	rk := recoveryRE.FindString(h.firstInitOutput())
	h.addToken("gh", "tok-1")
	out := filepath.Join(t.TempDir(), "m.cofferbak")
	h.mustRun("backup", "--out", out)
	vp, _ := store.VaultPath()
	h.mustRun("agent", "stop")
	h.secrets = []string{rk, testPass, testPass}
	h.mustRun("restore", "--force", out)
	rep := replacedFiles(t, vp)
	if len(rep) != 1 {
		t.Fatalf("replaced files %v", rep)
	}
	o := h.out.String()
	if !strings.Contains(o, "moved aside to "+filepath.Base(rep[0])) ||
		!strings.Contains(o, "kept for inspection; this machine will refuse to open it again") {
		t.Fatalf("restore --force output:\n%s", o)
	}
	if strings.Contains(o, "(not deleted)") {
		t.Errorf("output still implies the moved-aside vault is usable:\n%s", o)
	}
}
