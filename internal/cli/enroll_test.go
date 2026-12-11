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
	approveSeqRE = regexp.MustCompile(`(?m)^(\d+) \S+ enroll-approve `)
)

const newMachinePass = "new machine passphrase"

// enrollPair sets up old machine a (vault with item gh, rekeyed) and new
// machine b with a pending request, and approves it on a via --code-file
// with --out. It returns the copied file, the vault fingerprint a showed and
// a's audit seq of the enroll-approve entry (the copied vault's log head).
// COFFER_HOME points at b afterwards.
func enrollPair(t *testing.T) (a, b *harness, out, vaultFP, headSeq string) {
	t.Helper()
	a = newHarness(t)
	a.initUnlocked()
	a.addToken("gh", "tok-123")
	a.mustRun("rekey") // several audit-log keys on the old machine

	b = newHarness(t)
	codeFile := filepath.Join(t.TempDir(), "code.txt")
	b.mustRun("enroll-request", "--code-file", codeFile)
	reqOut := b.out.String()
	m := enrollFPRE.FindStringSubmatch(reqOut)
	cb, err := os.ReadFile(codeFile)
	if m == nil || err != nil || strings.TrimSpace(string(cb)) != enrollCodeRE.FindString(reqOut) {
		t.Fatalf("enroll-request code file / output mismatch (%v):\n%s", err, reqOut)
	}
	b.mustRun("status")
	if !strings.Contains(b.out.String(), "enroll: pending request "+m[1]) {
		t.Errorf("status does not show the pending request:\n%s", b.out.String())
	}

	a.use()
	out = filepath.Join(t.TempDir(), "for-b.coffer")
	a.mustRun("enroll-approve", "--code-file", codeFile, "--out", out)
	appOut := a.out.String()
	if !strings.Contains(appOut, m[1]) || !strings.Contains(appOut, out) {
		t.Fatalf("enroll-approve output:\n%s", appOut)
	}
	vm := vaultFPRE.FindStringSubmatch(appOut)
	if vm == nil {
		t.Fatalf("enroll-approve shows no vault fingerprint:\n%s", appOut)
	}
	a.mustRun("audit", "show", "--last", "1")
	sm := approveSeqRE.FindStringSubmatch(a.out.String())
	if sm == nil {
		t.Fatalf("no enroll-approve entry on the old machine:\n%s", a.out.String())
	}
	b.use()
	return a, b, out, vm[1], sm[1]
}

func TestEnrollTwoMachines(t *testing.T) {
	a, b, out, vaultFP, headSeq := enrollPair(t)

	// Old machine refusals.
	a.use()
	if code := a.run("enroll-request"); code != ExitError || !strings.Contains(a.errb.String(), "already") {
		t.Errorf("enroll-request with a vault: exit %d, %s", code, a.errb.String())
	}
	b.use()
	b.mustRun("enroll-request") // a second request for the checks below; replaced again later
	code := enrollCodeRE.FindString(b.out.String())
	a.use()
	other := filepath.Join(t.TempDir(), "other.coffer")
	for _, args := range [][]string{
		{"enroll-approve"},
		{"enroll-approve", code, "--code-file", "-"},
	} {
		if c := a.run(args...); c != ExitUsage {
			t.Errorf("%v: exit %d, want usage", args[1:], c)
		}
	}
	if c := a.run("enroll-approve", code, "--out", filepath.Join(a.home, "copy.coffer")); c != ExitError ||
		!strings.Contains(a.errb.String(), "data directory") {
		t.Errorf("--out inside the data dir: exit %d, %s", c, a.errb.String())
	}
	// Denied presence (code from stdin): exit 3, nothing written.
	a.presence.deny.Store(true)
	a.stdin = code + "\n"
	if c := a.run("enroll-approve", "--code-file", "-", "--out", other); c != ExitDenied {
		t.Errorf("denied approve: exit %d, %s", c, a.errb.String())
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("--out written despite denial")
	}
	a.presence.deny.Store(false)
	if c := a.run("enroll-approve", "not-a-code"); c != ExitError || !strings.Contains(a.errb.String(), "enrollment code") {
		t.Errorf("bad code: exit %d, %s", c, a.errb.String())
	}
	a.mustRun("audit", "verify")

	// The file approved for the FIRST request no longer matches the pending
	// (second) request: refused; then make the pair consistent again.
	b.use()
	b.confirm = &vaultFP
	b.secrets = []string{newMachinePass, newMachinePass}
	if c := b.run("enroll-complete", out); c != ExitError || !strings.Contains(b.errb.String(), "transfer slot") {
		t.Errorf("file for an older request: exit %d, %s", c, b.errb.String())
	}
	b.confirm = nil
	a, b, out, vaultFP, headSeq = enrollPair(t)

	// New machine: a wrong vault fingerprint aborts before any prompt/write.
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
	// Complete, typing the fingerprint A showed (mixed case, a space).
	typed := strings.ToUpper(vaultFP[:8]) + " " + vaultFP[8:]
	b.confirm = &typed
	b.mustRun("enroll-complete", out)
	b.confirm = nil
	compOut := b.out.String() + b.errb.String()
	if !strings.Contains(b.errb.String(), "stopped the running agent") {
		t.Errorf("enroll-complete did not stop the running agent: %s", b.errb.String())
	}
	if !strings.Contains(compOut, vaultFP) || !strings.Contains(compOut, "drift") || strings.Contains(compOut, "moved aside") {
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
	// Clean genesis: no warning, nothing quarantined, entry 1 is
	// enroll-complete naming the old machine's log head.
	b.mustRun("audit", "verify")
	if strings.Contains(b.out.String(), "WARNING") {
		t.Errorf("audit verify on the new machine warns:\n%s", b.out.String())
	}
	if m, _ := filepath.Glob(filepath.Join(b.home, "audit.log.tampered-*")); len(m) != 0 {
		t.Errorf("quarantined logs on the new machine: %v", m)
	}
	b.mustRun("audit", "show", "--last", "10")
	first := strings.SplitN(b.out.String(), "\n", 2)[0]
	if !strings.HasPrefix(first, "1 ") || !strings.Contains(first, "enroll-complete") ||
		!strings.Contains(first, "seq="+headSeq+" ") || !strings.Contains(first, vaultFP) {
		t.Errorf("first audit entry %q (want enroll-complete with source head seq %s)", first, headSeq)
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

// A leftover audit.log (from an earlier vault on the new machine) is moved
// aside, said so plainly, and the new log still verifies cleanly.
func TestEnrollCompleteLeftoverLog(t *testing.T) {
	_, b, out, vaultFP, _ := enrollPair(t)
	if err := os.WriteFile(filepath.Join(b.home, "audit.log"), []byte("old vault's log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.confirm = &vaultFP
	b.secrets = []string{newMachinePass, newMachinePass}
	b.mustRun("enroll-complete", out)
	b.confirm = nil
	if !strings.Contains(b.out.String(), "left over from an earlier vault") {
		t.Errorf("leftover log not reported:\n%s", b.out.String())
	}
	if m, _ := filepath.Glob(filepath.Join(b.home, "audit.log.tampered-*")); len(m) != 1 {
		t.Errorf("leftover log not kept aside: %v", m)
	}
	b.startAgent()
	b.secrets = []string{newMachinePass}
	b.mustRun("unlock")
	b.mustRun("audit", "verify")
	if strings.Contains(b.out.String(), "rebased") {
		t.Errorf("new log reported as rebased:\n%s", b.out.String())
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
