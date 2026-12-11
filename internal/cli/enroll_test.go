package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"coffer/internal/store"
)

// use points COFFER_HOME (store.Dir) at this harness's machine. Each
// harness's agent keeps the vault path it was started with.
func (h *harness) use() { h.t.Setenv("COFFER_HOME", h.home) }

var (
	enrollCodeRE = regexp.MustCompile(`\b[A-Z2-7]{1000}[A-Z2-7]+\b`)
	enrollFPRE   = regexp.MustCompile(`Fingerprint: ([A-Z2-7]{8})\b`)
	vaultFPRE    = regexp.MustCompile(`Vault fingerprint: ([0-9a-f]{16})\b`)
)

const newMachinePass = "new machine passphrase"

func TestEnrollTwoMachines(t *testing.T) {
	a := newHarness(t) // old machine
	a.initUnlocked()
	a.addToken("gh", "tok-123")
	a.mustRun("rekey") // several audit-log keys: the new machine's log must still verify

	b := newHarness(t) // new machine (COFFER_HOME now points at b)
	b.mustRun("enroll-request")
	reqOut := b.out.String()
	code := enrollCodeRE.FindString(reqOut)
	m := enrollFPRE.FindStringSubmatch(reqOut)
	if code == "" || m == nil {
		t.Fatalf("enroll-request output lacks code or fingerprint:\n%s", reqOut)
	}
	fp := m[1]
	for _, f := range []string{"pending-enroll", "pending-enroll.key"} {
		if _, err := os.Stat(filepath.Join(b.home, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}

	// Old machine: a vault exists, so it cannot itself request.
	a.use()
	if code := a.run("enroll-request"); code != ExitError || !strings.Contains(a.errb.String(), "already") {
		t.Errorf("enroll-request with a vault: exit %d, %s", code, a.errb.String())
	}
	// Denied presence: exit 3, nothing written.
	a.presence.deny.Store(true)
	out := filepath.Join(t.TempDir(), "for-b.coffer")
	if c := a.run("enroll-approve", code, "--out", out); c != ExitDenied {
		t.Errorf("denied approve: exit %d", c)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("--out written despite denial")
	}
	a.presence.deny.Store(false)
	if c := a.run("enroll-approve", "not-a-code"); c != ExitError || !strings.Contains(a.errb.String(), "enrollment code") {
		t.Errorf("bad code: exit %d, %s", c, a.errb.String())
	}
	a.mustRun("enroll-approve", code, "--out", out)
	appOut := a.out.String()
	if !strings.Contains(appOut, fp) || !strings.Contains(appOut, "matches") || !strings.Contains(appOut, out) {
		t.Errorf("enroll-approve output:\n%s", appOut)
	}
	if strings.Contains(appOut+a.errb.String(), "tok-123") {
		t.Error("secret in enroll-approve output")
	}
	vm := vaultFPRE.FindStringSubmatch(appOut)
	if vm == nil {
		t.Fatalf("enroll-approve shows no vault fingerprint:\n%s", appOut)
	}
	vaultFP := vm[1]
	a.mustRun("audit", "verify")
	a.mustRun("audit", "show", "--last", "5")
	if !strings.Contains(a.out.String(), "enroll-approve") || !strings.Contains(a.out.String(), fp) {
		t.Errorf("old machine audit lacks enroll-approve:\n%s", a.out.String())
	}

	// New machine: a wrong vault fingerprint aborts before any prompt/write.
	b.use()
	wrong := "0123456789abcdef"
	b.confirm = &wrong
	b.secrets = []string{newMachinePass, newMachinePass}
	if c := b.run("enroll-complete", out); c != ExitError || !strings.Contains(b.errb.String(), "fingerprint mismatch") {
		t.Errorf("wrong vault fingerprint: exit %d, %s", c, b.errb.String())
	}
	if len(b.secrets) != 2 {
		t.Error("passphrase asked despite fingerprint mismatch")
	}
	if _, err := os.Stat(filepath.Join(b.home, "vault.coffer")); !os.IsNotExist(err) {
		t.Error("vault written despite fingerprint mismatch")
	}
	// Complete from the copied file, typing the fingerprint A showed.
	typed := strings.ToUpper(vaultFP[:8]) + " " + vaultFP[8:]
	b.confirm = &typed
	b.mustRun("enroll-complete", out)
	b.confirm = nil
	compOut := b.out.String() + b.errb.String()
	if !strings.Contains(b.errb.String(), "stopped the running agent") {
		t.Errorf("enroll-complete did not stop the running agent: %s", b.errb.String())
	}
	if !strings.Contains(compOut, fp) || !strings.Contains(compOut, "drift") {
		t.Errorf("enroll-complete output:\n%s", compOut)
	}
	for _, f := range []string{"pending-enroll", "pending-enroll.key"} {
		if _, err := os.Stat(filepath.Join(b.home, f)); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", f, err)
		}
	}
	b.startAgent()
	b.secrets = []string{newMachinePass}
	b.mustRun("unlock")
	b.mustRun("get", "gh")
	if b.out.String() != "tok-123" {
		t.Errorf("secret on new machine = %q", b.out.String())
	}
	b.mustRun("audit", "verify")
	b.mustRun("audit", "show", "--last", "10")
	if !strings.Contains(b.out.String(), "enroll-complete") {
		t.Errorf("new machine audit lacks enroll-complete:\n%s", b.out.String())
	}
	// Second completion / request on the new machine: refused (vault exists).
	b.secrets = []string{newMachinePass, newMachinePass}
	if c := b.run("enroll-complete", out); c != ExitError || !strings.Contains(b.errb.String(), "already") {
		t.Errorf("second enroll-complete: exit %d, %s", c, b.errb.String())
	}
	if len(b.secrets) != 2 {
		t.Error("enroll-complete asked for a passphrase before refusing")
	}
	if c := b.run("enroll-request"); c != ExitError {
		t.Errorf("enroll-request on enrolled machine: exit %d", c)
	}

	// The old machine keeps working with its own vault.
	a.use()
	a.mustRun("get", "gh")
	if a.out.String() != "tok-123" {
		t.Errorf("old machine secret = %q", a.out.String())
	}
}

func TestEnrollCompleteNeedsTransferSlot(t *testing.T) {
	a := newHarness(t)
	a.initUnlocked()
	bak := filepath.Join(t.TempDir(), "b.cofferbak")
	a.mustRun("backup", "--out", bak)
	vp, _ := store.VaultPath()

	b := newHarness(t)
	// No pending request yet.
	b.secrets = []string{newMachinePass, newMachinePass}
	if c := b.run("enroll-complete", vp); c != ExitError || !strings.Contains(b.errb.String(), "enroll-request") {
		t.Errorf("without a request: exit %d, %s", c, b.errb.String())
	}
	b.mustRun("enroll-request")
	// A vault file without a transfer slot (never approved), or a backup.
	for _, f := range []string{vp, bak} {
		b.secrets = []string{newMachinePass, newMachinePass}
		if c := b.run("enroll-complete", f); c != ExitError || !strings.Contains(b.errb.String(), "transfer slot") {
			t.Errorf("enroll-complete %s: exit %d, %s", filepath.Base(f), c, b.errb.String())
		}
		if len(b.secrets) != 2 {
			t.Error("asked for a passphrase before refusing")
		}
	}
	if _, err := os.Stat(filepath.Join(b.home, "vault.coffer")); !os.IsNotExist(err) {
		t.Error("vault created")
	}
}
