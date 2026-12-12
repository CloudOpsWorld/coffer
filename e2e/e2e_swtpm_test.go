//go:build e2e && testhooks && swtpm && linux

package e2e

// End to end on a software TPM (Plan 2 Task 12): the coffer binary runs
// with the Linux TPM selection (sealed device secret "tpm2-linux", the
// per-user NV rollback counter) pointed at an swtpm simulator through the
// test hook COFFER_TEST_TPM_SOCKET. Presence stays on the test hook's
// auto-approve, so no fprintd or pinentry is needed.
//
//	go test -count=1 -v -tags e2e,testhooks,swtpm -run Swtpm ./e2e/
//
// (or `make swtpm-test`). Each test starts its own simulator with fresh
// state and skips when swtpm is not installed. The DA lockout test lowers
// the dictionary-attack threshold on that simulator only: never on a real
// TPM (global constraints, R21).

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/tpm2"
)

// newTPMMachine starts an swtpm and a machine whose coffer runs on it.
// swtpm is started first so that its cleanup (stop) runs after the
// machine's agent has been stopped.
func newTPMMachine(t *testing.T, name string) (*machine, *tpm2.Swtpm) {
	t.Helper()
	sw := tpm2.StartSwtpm(t) // skips when swtpm is not installed
	m := newMachine(t, name)
	m.tpmSock = sw.Socket()
	return m, sw
}

// checkOnTPM asserts that coffer really uses the TPM selection: the
// sealed-object backend and the NV counter, not the fake or soft ones.
func checkOnTPM(t *testing.T, m *machine) {
	t.Helper()
	if d := m.statusLine("device"); !strings.HasPrefix(d, "tpm2-linux, hardware") {
		t.Fatalf("status device %q, want tpm2-linux, hardware", d)
	}
	if c := m.statusLine("counter"); !strings.HasPrefix(c, "tpm-nv") {
		t.Fatalf("status counter %q, want the TPM NV counter", c)
	}
}

func checkProtection(t *testing.T, m *machine) {
	t.Helper()
	if p := m.statusLine("protection"); p != "tpm2-linux backend, hardware" {
		t.Fatalf("status protection %q, want tpm2-linux backend, hardware", p)
	}
}

// TestSwtpmLifecycle: init → add → lock → unlock (TPM sealed object +
// passphrase) → get → backup (verify, deep) → lose the data directory →
// restore (the user's NV index survives and is reused) → unlock → get →
// audit verify; then the rollback check: an older copy of the vault file,
// taken before a structural change, is refused by the NV counter.
func TestSwtpmLifecycle(t *testing.T) {
	m, _ := newTPMMachine(t, "home")
	outDir := t.TempDir()
	bak := filepath.Join(outDir, "vault.cofferbak")
	vp := filepath.Join(m.home, "vault.coffer")

	checkOnTPM(t, m)
	rk := m.initVault(passA)
	m.ok(passA+"\n", true, "unlock")
	checkProtection(t, m)
	m.addToken("gh", tokenV)
	m.ok("", true, "lock")
	if st := m.statusLine("state"); st != "locked" {
		t.Fatalf("after lock: state %q", st)
	}
	m.ok(passA+"\n", true, "unlock")
	m.getEquals("gh", tokenV)

	r := m.ok("", true, "backup", "--out", bak)
	t.Logf("backup: %s", strings.SplitN(r.stdout, "\n", 2)[0])
	r = m.ok("", true, "backup", "verify", bak)
	if !strings.Contains(r.stdout, "backup integrity OK") {
		t.Fatalf("backup verify: unexpected output:\n%s", r.stdout)
	}
	r = m.ok(rk+"\n", true, "backup", "verify", "--deep", bak)
	if !strings.Contains(r.stdout, "every item verified with the recovery key") {
		t.Fatalf("backup verify --deep: unexpected output:\n%s", r.stdout)
	}

	// Lose the data directory (sealed objects, PIN file, audit log); the
	// NV index stays in the TPM, as on a real machine.
	m.ok("", true, "agent", "stop")
	if err := os.RemoveAll(m.home); err != nil {
		t.Fatalf("wipe home: %v", err)
	}
	r = m.ok(rk+"\n"+passB+"\n"+passB+"\n", true, "restore", bak)
	if !strings.Contains(r.stdout, "Vault restored") {
		t.Fatalf("restore: unexpected output:\n%s", r.stdout)
	}
	m.ok(passB+"\n", true, "unlock")
	checkProtection(t, m)
	m.getEquals("gh", tokenV)
	m.auditVerifyOK()

	// Rollback: copy the file now, make a structural change (the NV
	// counter steps), then put the copy back. An audit-only save (lock,
	// unlock, use) does not step the counter (R20), so the copy is taken
	// after the lock and the change is an add.
	m.ok("", true, "lock")
	old, err := os.ReadFile(vp)
	if err != nil {
		t.Fatal(err)
	}
	m.ok(passB+"\n", true, "unlock")
	m.addToken("second", tokenV+"2")
	m.ok("", true, "agent", "stop")
	if err := os.WriteFile(vp, old, 0o600); err != nil {
		t.Fatal(err)
	}
	r = m.run(passB+"\n", "unlock")
	if r.code == 0 || !strings.Contains(r.stderr, "rollback counter") {
		t.Fatalf("unlock of an older copy: exit %d, want a rollback refusal\nstderr:\n%s", r.code, r.stderr)
	}
	t.Logf("unlock of an older copy: exit %d: %s", r.code, lastLine(r.stderr))
}

// TestSwtpmLockout: with the simulator's DA threshold lowered to three
// failures, three wrong passphrases are each "wrong passphrase" (the TPM
// refuses the sealed object's auth), and then even the right passphrase
// gets the TPM lockout message.
func TestSwtpmLockout(t *testing.T) {
	m, sw := newTPMMachine(t, "home")
	m.initVault(passA)
	m.ok(passA+"\n", true, "unlock")
	checkProtection(t, m)
	m.ok("", true, "agent", "stop")

	// Lower the DA threshold: exactly three more failures lock the TPM
	// out, with an hour's recovery so it stays locked for the test. The
	// connection is closed before coffer runs (swtpm serves one at a time).
	tp := sw.TPM()
	st, err := tp.LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.SetDAParametersForTest(st.Counter+3, 3600, 3600); err != nil {
		t.Fatal(err)
	}
	if err := tp.Close(); err != nil && err != io.EOF {
		t.Logf("close swtpm connection: %v", err)
	}

	for i := 1; i <= 3; i++ {
		r := m.run("not the passphrase\n", "unlock")
		if r.code == 0 || !strings.Contains(r.stderr, "wrong passphrase") {
			t.Fatalf("wrong passphrase %d: exit %d\nstderr:\n%s", i, r.code, r.stderr)
		}
		t.Logf("wrong passphrase %d: exit %d: %s", i, r.code, lastLine(r.stderr))
	}
	r := m.run(passA+"\n", "unlock")
	if r.code == 0 || !strings.Contains(r.stderr, "locked out") {
		t.Fatalf("unlock after three failures: exit %d, want the TPM lockout message\nstderr:\n%s", r.code, r.stderr)
	}
	t.Logf("unlock after three failures: exit %d: %s", r.code, lastLine(r.stderr))
}
