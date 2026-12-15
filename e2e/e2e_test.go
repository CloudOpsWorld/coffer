//go:build e2e

// Package e2e drives the real coffer binary end to end. It needs a binary
// built with -tags testhooks (piped passphrases, fake hardware key, automatic
// presence); run it with
//
//	go test -tags e2e,testhooks ./e2e/
//
// TestReleasePresence runs the agent with the release presence backend (no
// COFFER_TEST_PRESENCE) to check the default flow as shipped.
//
// The test builds that binary itself, or uses the prebuilt one named by
// COFFER_E2E_BIN (for running a cross-compiled test binary where no Go
// toolchain is installed, e.g. WSL). Every test gets its own COFFER_HOME,
// so its agent is separate from any agent of the user, and stops it.
//
// Secrets (passphrases, the recovery key, item secrets) are never logged:
// output of commands that print them is not passed to t.Log.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/ipc/ipctest"
)

const (
	passA   = "correct horse battery staple"
	passB   = "another machine passphrase"
	tokenV  = "ghp_e2eTokenValue0123456789abcdef"
	cmdWait = 90 * time.Second
)

var (
	binOnce sync.Once
	binPath string
	binErr  error
	binDir  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	if srvDir != "" { // team_test.go
		os.RemoveAll(srvDir)
	}
	os.Exit(code)
}

// coffer returns the path of a testhooks build of coffer.
func coffer(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		if p := os.Getenv("COFFER_E2E_BIN"); p != "" {
			binPath, binErr = filepath.Abs(p)
		} else {
			binDir, binErr = os.MkdirTemp("", "coffer-e2e-bin")
			if binErr != nil {
				return
			}
			binPath = filepath.Join(binDir, "coffer")
			if runtime.GOOS == "windows" {
				binPath += ".exe"
			}
			cmd := exec.Command("go", "build", "-tags", "testhooks", "-o", binPath, "coffer/cmd/coffer")
			cmd.Dir = ".." // module root
			if out, err := cmd.CombinedOutput(); err != nil {
				binErr = fmt.Errorf("go build: %v\n%s", err, out)
				return
			}
		}
		out, err := exec.Command(binPath, "version").Output()
		if err == nil && !bytes.Contains(out, []byte("+testhooks")) {
			err = fmt.Errorf("%s is not a testhooks build (version: %q); build it with -tags testhooks", binPath, out)
		}
		if err != nil {
			binErr = err
		}
	})
	if binErr != nil {
		t.Fatalf("coffer binary: %v", binErr)
	}
	return binPath
}

// machine is one coffer data directory (one simulated machine).
type machine struct {
	t    *testing.T
	bin  string
	home string
	// release: no COFFER_TEST_PRESENCE, so the agent uses the release
	// presence backend (the vault passphrase, asked on its own terminal).
	release bool
	// tpmSock: run with the Linux TPM selection on this swtpm socket
	// (COFFER_TEST_TPM_SOCKET) instead of the file-backed fake hardware
	// key (e2e_swtpm_test.go).
	tpmSock string
	// teamSync: the agent's background team sync and re-share interval
	// (COFFER_TEST_TEAM_SYNC, a Go duration); empty: the default 15
	// minutes. It must be set before the agent starts.
	teamSync string
}

// newMachine creates a data directory and registers stopping its agent;
// cleanups run LIFO, so the agent is stopped before the directory is
// removed. The agent's sockets live in it, so it is short (ipctest.Dir:
// t.TempDir can exceed sun_path on macOS) and under os.TempDir(), as
// test-hook builds require.
func newMachine(t *testing.T, name string) *machine {
	t.Helper()
	m := &machine{t: t, bin: coffer(t), home: filepath.Join(ipctest.Dir(t), name)}
	t.Cleanup(func() { m.stopAgent() })
	return m
}

func (m *machine) env() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(k), "COFFER_") || strings.EqualFold(k, "SSH_AUTH_SOCK") {
			continue
		}
		env = append(env, kv)
	}
	// Item locks with the cheapest Argon2id (8 MiB) instead of 256 MiB.
	env = append(env, "COFFER_HOME="+m.home, "COFFER_TEST_LOCK_KDF=min")
	if m.tpmSock != "" {
		env = append(env, "COFFER_TEST_TPM_SOCKET="+m.tpmSock)
	} else {
		env = append(env, "COFFER_TEST_BACKEND=fake")
	}
	if !m.release {
		env = append(env, "COFFER_TEST_PRESENCE=auto")
	}
	if m.teamSync != "" {
		env = append(env, "COFFER_TEST_TEAM_SYNC="+m.teamSync)
	}
	return env
}

type result struct {
	code           int
	stdout, stderr string
}

// run runs coffer with stdin and returns its exit code and output.
func (m *machine) run(stdin string, args ...string) result {
	m.t.Helper()
	if len(args) > 0 && args[0] == "team" {
		paceTeam() // team_test.go
	}
	ctx, cancel := context.WithTimeout(context.Background(), cmdWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.bin, args...)
	cmd.Env = m.env()
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var xe *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &xe):
		r.code = xe.ExitCode()
	default:
		m.t.Fatalf("coffer %s: %v", args[0], err)
	}
	if ctx.Err() != nil {
		m.t.Fatalf("coffer %s: timed out after %s", args[0], cmdWait)
	}
	return r
}

// ok runs coffer and fails the test unless it exits 0. Output is shown on
// failure only for commands that print no secrets (logOut).
func (m *machine) ok(stdin string, logOut bool, args ...string) result {
	m.t.Helper()
	r := m.run(stdin, args...)
	if r.code != 0 {
		if logOut {
			m.t.Fatalf("coffer %s: exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
		}
		m.t.Fatalf("coffer %s: exit %d (output withheld: may hold secrets)\nstderr:\n%s", args[0], r.code, r.stderr)
	}
	m.t.Logf("coffer %s: exit 0", strings.Join(args, " "))
	return r
}

var agentPIDRE = regexp.MustCompile(`(?m)^agent:\s+running \(pid (\d+)\)`)

// stopAgent stops the machine's agent with `coffer agent stop`; if that
// fails, it kills the agent by the pid `coffer status` reported, so no
// agent outlives the test.
func (m *machine) stopAgent() {
	pid := 0
	if out, err := m.command(10*time.Second, "status").Output(); err == nil {
		if mm := agentPIDRE.FindSubmatch(out); mm != nil {
			fmt.Sscan(string(mm[1]), &pid)
		}
	}
	if out, err := m.command(30*time.Second, "agent", "stop").CombinedOutput(); err != nil {
		m.t.Errorf("coffer agent stop (%s): %v\n%s", m.home, err, out)
		if pid > 0 {
			if p, err := os.FindProcess(pid); err == nil {
				m.t.Logf("killing agent pid %d", pid)
				p.Kill()
			}
		}
	}
}

// command returns a coffer command for this machine, bounded by d.
func (m *machine) command(d time.Duration, args ...string) *exec.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	m.t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, m.bin, args...)
	cmd.Env = m.env()
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

var recoveryKeyRE = regexp.MustCompile(`^\s*([A-Z2-7]{4}(?:-[A-Z2-7]{4}){13})\s*$`)

// initVault runs the interactive `coffer init`: passphrase twice, then
// (after reading the recovery key from stdout) the key's last group. It
// returns the recovery key; it is never logged.
func (m *machine) initVault(pass string) string {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.bin, "init")
	cmd.Env = m.env()
	cmd.WaitDelay = 5 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		m.t.Fatal(err)
	}
	io.WriteString(stdin, pass+"\n"+pass+"\n")
	var key string
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if mm := recoveryKeyRE.FindStringSubmatch(sc.Text()); mm != nil && key == "" {
			key = mm[1]
			io.WriteString(stdin, key[strings.LastIndexByte(key, '-')+1:]+"\n")
			stdin.Close()
		}
	}
	if key == "" {
		stdin.Close()
	}
	err = cmd.Wait()
	if key == "" {
		m.t.Fatalf("coffer init printed no recovery key (err %v)\nstderr:\n%s", err, errb.String())
	}
	if err != nil {
		m.t.Fatalf("coffer init: %v\nstderr:\n%s", err, errb.String())
	}
	m.t.Logf("coffer init: exit 0 (recovery key captured, %d groups)", strings.Count(key, "-")+1)
	return key
}

// statusLine returns the value of the "<name>:" line of `coffer status`.
func (m *machine) statusLine(name string) string {
	m.t.Helper()
	r := m.ok("", true, "status")
	for _, l := range strings.Split(r.stdout, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), name+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	m.t.Fatalf("coffer status has no %q line:\n%s", name, r.stdout)
	return ""
}

func (m *machine) addToken(name, value string) {
	m.t.Helper()
	m.ok(value, false, "add", name, "--type", "token", "--stdin", "--field", "username=e2e")
}

func (m *machine) getEquals(name, want string) {
	m.t.Helper()
	r := m.ok("", false, "get", name)
	if r.stdout != want {
		m.t.Fatalf("coffer get %s: the secret differs from the stored one (got %d bytes, want %d)", name, len(r.stdout), len(want))
	}
	m.t.Logf("coffer get %s: secret matches", name)
}

func (m *machine) auditVerifyOK() {
	m.t.Helper()
	r := m.ok("", true, "audit", "verify")
	if !strings.Contains(r.stdout, "audit log OK") || strings.Contains(r.stdout, "WARNING") {
		m.t.Fatalf("audit verify: unexpected output:\n%s", r.stdout)
	}
	m.t.Logf("audit verify: %s", lastLine(r.stdout))
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(ls[len(ls)-1])
}

// TestBackupRestoreAudit: init, add a token, generate an SSH key, read the
// token back, list keys over the SSH agent, back up and verify, wipe the
// data directory, restore with the recovery key, read the token back, verify
// the audit log, then tamper with one audit entry and see verify fail.
func TestBackupRestoreAudit(t *testing.T) {
	m := newMachine(t, "home")
	outDir := t.TempDir() // the backup lives outside the home we wipe
	bak := filepath.Join(outDir, "vault.cofferbak")

	rk := m.initVault(passA)
	m.ok(passA+"\n", true, "unlock")
	m.addToken("gh", tokenV)
	pub := strings.TrimSpace(m.ok("", true, "gen-ssh-key", "deploy").stdout)
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("gen-ssh-key printed %q, want an ssh-ed25519 public key", pub)
	}
	m.getEquals("gh", tokenV)

	t.Run("ssh-add", func(t *testing.T) {
		ssh := m.statusLine("ssh")
		if strings.HasPrefix(ssh, "off") {
			t.Skipf("the agent runs without SSH here (%s); on Windows \\\\.\\pipe\\openssh-ssh-agent is usually held by the OpenSSH agent service", ssh)
		}
		sshAdd, err := exec.LookPath("ssh-add")
		if err != nil {
			t.Skip("ssh-add not installed")
		}
		cmd := exec.Command(sshAdd, "-L")
		cmd.Env = append(m.env(), "SSH_AUTH_SOCK="+ssh)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-add -L (SSH_AUTH_SOCK=%s): %v\n%s", ssh, err, out)
		}
		want := strings.Join(strings.Fields(pub)[:2], " ")
		found := false
		for _, l := range strings.Split(string(out), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0]+" "+f[1] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("ssh-add -L does not list the generated key %q:\n%s", want, out)
		}
		t.Logf("ssh-add -L via %s lists the generated key", ssh)
	})

	r := m.ok("", true, "backup", "--out", bak)
	t.Logf("backup: %s", strings.SplitN(r.stdout, "\n", 2)[0])
	r = m.ok("", true, "backup", "verify", bak)
	if !strings.Contains(r.stdout, "backup integrity OK") || !strings.Contains(r.stdout, "items:       2") {
		t.Fatalf("backup verify: unexpected output:\n%s", r.stdout)
	}
	r = m.ok(rk+"\n", true, "backup", "verify", "--deep", bak)
	if !strings.Contains(r.stdout, "every item verified with the recovery key") {
		t.Fatalf("backup verify --deep: unexpected output:\n%s", r.stdout)
	}

	// Lose the machine: stop the agent, remove the whole data directory.
	m.ok("", true, "agent", "stop")
	if err := os.RemoveAll(m.home); err != nil {
		t.Fatalf("wipe home: %v", err)
	}
	if r := m.run("", "get", "gh"); r.code == 0 {
		t.Fatal("get succeeded with the data directory wiped")
	}
	m.stopAgent() // the failed get may have started an agent with no vault

	r = m.ok(rk+"\n"+passB+"\n"+passB+"\n", true, "restore", bak)
	if !strings.Contains(r.stdout, "Vault restored") {
		t.Fatalf("restore: unexpected output:\n%s", r.stdout)
	}
	m.ok(passB+"\n", true, "unlock")
	m.getEquals("gh", tokenV)
	m.auditVerifyOK()

	// Tamper: flip one letter of a keyed entry's string value in place
	// (same length, JSON stays valid), while the agent holds the log open.
	lp := filepath.Join(m.home, "audit.log")
	tamper(t, lp, `"kind":"restore"`, `"kind":"rest0re"`)
	r = m.run("", "audit", "verify")
	if r.code != 1 || !strings.Contains(r.stderr, "TAMPERED") {
		t.Fatalf("audit verify after tampering: exit %d, want 1 with TAMPERED\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	t.Logf("audit verify after tampering: exit %d: %s", r.code, lastLine(r.stderr))
}

// tamper replaces the first occurrence of old (same length as new) in file
// p, writing in place so it works while another process holds p open.
func tamper(t *testing.T, p, old, new string) {
	t.Helper()
	if len(old) != len(new) {
		t.Fatal("tamper: lengths differ")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte(old))
	if i < 0 {
		t.Fatalf("tamper: %s holds no %s", p, old)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte(new), int64(i)); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

var vaultFPRE = regexp.MustCompile(`(?m)^Vault fingerprint: (\S.*?)\s*$`)

// TestDeviceTransfer: machine B requests enrollment (code file), machine A
// approves it into a vault file copy, B completes with the typed vault
// fingerprint and a new passphrase, B reads A's token, and the audit logs
// of both verify.
func TestDeviceTransfer(t *testing.T) {
	a := newMachine(t, "a")
	b := newMachine(t, "b")
	carry := t.TempDir() // the "USB stick": outside both homes
	code := filepath.Join(carry, "enroll.code")
	vf := filepath.Join(carry, "vault-for-b.coffer")

	a.initVault(passA)
	a.ok(passA+"\n", true, "unlock")
	a.addToken("gh", tokenV)

	r := b.ok("", true, "enroll-request", "--code-file", code)
	if !strings.Contains(r.stdout, "Fingerprint: ") {
		t.Fatalf("enroll-request: unexpected output:\n%s", r.stdout)
	}
	if st := b.statusLine("enroll"); !strings.HasPrefix(st, "pending request") {
		t.Fatalf("status on B: enroll line %q, want a pending request", st)
	}

	r = a.ok("", true, "enroll-approve", "--code-file", code, "--out", vf)
	mm := vaultFPRE.FindStringSubmatch(r.stdout)
	if mm == nil {
		t.Fatalf("enroll-approve printed no vault fingerprint:\n%s", r.stdout)
	}
	vfp := mm[1]

	// A wrong fingerprint is refused and writes nothing.
	r = b.run("WRONG-FINGERPRINT\n", "enroll-complete", vf)
	if r.code != 1 || !strings.Contains(r.stderr, "fingerprint mismatch") {
		t.Fatalf("enroll-complete with a wrong fingerprint: exit %d\nstderr:\n%s", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(b.home, "vault.coffer")); !os.IsNotExist(err) {
		t.Fatalf("enroll-complete with a wrong fingerprint wrote a vault (stat: %v)", err)
	}

	r = b.ok(vfp+"\n"+passB+"\n"+passB+"\n", true, "enroll-complete", vf)
	if !strings.Contains(r.stdout, "This machine now has its own vault") {
		t.Fatalf("enroll-complete: unexpected output:\n%s", r.stdout)
	}
	b.ok(passB+"\n", true, "unlock")
	b.getEquals("gh", tokenV)
	b.auditVerifyOK()
	a.auditVerifyOK()

	// The enrollment is on record on both sides.
	for _, x := range []struct {
		m    *machine
		kind string
	}{{a, "enroll-approve"}, {b, "enroll-complete"}} {
		r := x.m.ok("", true, "audit", "show", "--last", "50")
		if !strings.Contains(r.stdout, " "+x.kind+" ") {
			t.Fatalf("audit show on %s lacks a %s entry:\n%s", filepath.Base(x.m.home), x.kind, r.stdout)
		}
	}
}

// startDetachedAgent starts `coffer agent --no-ssh` with no terminal or
// console (as a background agent would have), its output going to a file,
// and waits until it answers. (--no-ssh: on Windows the OpenSSH agent
// service usually holds the SSH pipe, which a foreground agent refuses.)
func (m *machine) startDetachedAgent() {
	m.t.Helper()
	logPath := filepath.Join(m.t.TempDir(), "agent.out")
	logf, err := os.Create(logPath)
	if err != nil {
		m.t.Fatal(err)
	}
	cmd := exec.Command(m.bin, "agent", "--no-ssh")
	cmd.Env = m.env()
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = detached()
	if err := cmd.Start(); err != nil {
		logf.Close()
		m.t.Fatalf("start agent: %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); logf.Close(); close(exited) }()
	m.t.Cleanup(func() {
		select {
		case <-exited:
			return
		default:
		}
		m.stopAgent()
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			m.t.Errorf("the detached agent did not exit after agent stop; killing it")
			cmd.Process.Kill()
			<-exited
		}
	})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if strings.HasPrefix(m.statusLine("agent"), "running") {
			return
		}
		select {
		case <-exited:
			b, _ := os.ReadFile(logPath)
			m.t.Fatalf("the detached agent exited:\n%s", b)
		default:
		}
		if time.Now().After(deadline) {
			m.t.Fatal("the detached agent did not come up")
		}
	}
}

// TestReleasePresence: with the release presence backend (the vault
// passphrase, asked on the agent's own terminal), no agent is ever
// auto-started (it could never ask), and an agent without a terminal
// reports "cannot ask for confirmation" (exit 5, audit decision
// "unavailable"), never "denied".
func TestReleasePresence(t *testing.T) {
	m := newMachine(t, "home")
	m.initVault(passA)
	m.ok(passA+"\n", true, "unlock") // test presence: auto-started agent
	m.addToken("gh", tokenV)
	m.ok("", true, "agent", "stop")

	m.release = true
	const guidance = "Run `coffer agent` in a terminal window"
	checkNoPresence := func(what string, r result) {
		t.Helper()
		if r.code != 5 || !strings.Contains(r.stderr, guidance) || strings.Contains(r.stderr, "denied") {
			t.Fatalf("%s: exit %d, want 5 with the guidance and no \"denied\"\nstderr:\n%s", what, r.code, r.stderr)
		}
		t.Logf("%s: exit 5: %s", what, strings.TrimSpace(r.stderr))
	}

	// (a) No agent running: none is started.
	checkNoPresence("get with no agent", m.run("", "get", "gh"))
	if st := m.statusLine("agent"); st != "not running" {
		t.Fatalf("after get: agent %q, want not running (nothing may be auto-started)", st)
	}
	// Test builds use the software selection by default (Task 11: never
	// Windows Hello, the TPM or the Keychain unless COFFER_TEST_PLATFORM=real),
	// and status says so.
	if st := m.statusLine("counter"); st != "soft (software)" {
		t.Fatalf("status counter %q, want the soft counter", st)
	}
	if st := m.statusLine("presence"); !strings.Contains(st, "terminal") {
		t.Fatalf("status presence %q, want the terminal prompt", st)
	}

	// (b) An agent without a terminal.
	m.startDetachedAgent()
	m.ok(passA+"\n", true, "unlock")
	checkNoPresence("get via an agent with no terminal", m.run("", "get", "gh"))
	r := m.ok("", true, "audit", "show", "--last", "5")
	if !strings.Contains(r.stdout, `decision="unavailable"`) || strings.Contains(r.stdout, `decision="denied"`) {
		t.Fatalf("audit show: want a decision=\"unavailable\" entry and no denied one:\n%s", r.stdout)
	}
}
