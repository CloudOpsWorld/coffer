package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/store"
)

// The test binary doubles as the child process for `coffer run`.
func TestMain(m *testing.M) {
	if os.Getenv("COFFER_CLI_TEST_HELPER") == "1" {
		v := os.Getenv("TOKEN")
		sum := sha256.Sum256([]byte(v))
		fmt.Printf("present=%v sha256=%s\n", v != "", hex.EncodeToString(sum[:]))
		if c := os.Getenv("COFFER_CLI_TEST_EXIT"); c != "" {
			var n int
			fmt.Sscan(c, &n)
			os.Exit(n)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const testPass = "correct horse battery staple"

// switchPresence approves unless deny is set.
type switchPresence struct{ deny atomic.Bool }

func (p *switchPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	if p.deny.Load() {
		return hw.ErrDenied
	}
	return nil
}

// harness runs CLI commands in-process against an agent served on a private
// test endpoint, with COFFER_HOME set to a temp dir.
type harness struct {
	t        *testing.T
	home     string
	be       *soft.FakeHardware
	presence *switchPresence
	sock     string

	mu        sync.Mutex
	out, errb bytes.Buffer
	stdin     string
	secrets   []string // queued answers for ReadSecret
	stdoutTTY bool
	clip      *fakeClipboard
	initOut   string // output of init (holds the recovery key)
}

func testEndpoint(dir string) string {
	if runtime.GOOS == "windows" {
		b := make([]byte, 6)
		rand.Read(b)
		return "coffer-cli-test-" + hex.EncodeToString(b)
	}
	return filepath.Join(dir, "s", "agent.sock")
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	home := t.TempDir()
	t.Setenv("COFFER_HOME", home)
	h := &harness{t: t, home: home, be: soft.NewFakeHardware(), presence: &switchPresence{}, clip: &fakeClipboard{}}
	h.startAgent()
	return h
}

func (h *harness) startAgent() {
	t := h.t
	h.sock = testEndpoint(h.home)
	l, err := ipc.Listen(h.sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	vp, _ := store.VaultPath()
	srv := &agent.Server{Vault: vp, Socket: h.sock, Listener: l, Backend: h.be, Presence: h.presence,
		Counter: soft.NewCounter(h.home)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
}

func (h *harness) env() *Env {
	return &Env{
		Version:   "test",
		Stdin:     strings.NewReader(h.stdin),
		Stdout:    &lockedWriter{mu: &h.mu, w: &h.out},
		Stderr:    &lockedWriter{mu: &h.mu, w: &h.errb},
		StdinTTY:  func() bool { return false },
		StdoutTTY: func() bool { return h.stdoutTTY },
		ReadSecret: func(prompt string) ([]byte, error) {
			if len(h.secrets) == 0 {
				return nil, errors.New("test: no secret queued")
			}
			s := h.secrets[0]
			h.secrets = h.secrets[1:]
			return []byte(s), nil
		},
		ReadLine: func(prompt string) (string, error) {
			// Confirmation of the recovery key: echo back its last group.
			h.mu.Lock()
			all := h.out.String() + h.errb.String()
			h.mu.Unlock()
			keys := recoveryRE.FindAllString(all, -1)
			if len(keys) == 0 {
				return "", errors.New("test: no recovery key shown")
			}
			k := keys[len(keys)-1]
			return k[strings.LastIndexByte(k, '-')+1:], nil
		},
		Backends: func(dir string) (hw.Backend, hw.Presence, hw.Counter) {
			return h.be, h.presence, soft.NewCounter(dir)
		},
		Connect:    func() (*agent.Client, error) { return agent.Dial(h.sock) },
		Running:    func() (*agent.Client, error) { return agent.Dial(h.sock) },
		Clipboard:  h.clip,
		ClearAfter: 50 * time.Millisecond,
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

var recoveryRE = regexp.MustCompile(`\b[A-Z2-7]{4}(?:-[A-Z2-7]{4}){13}\b`)

// run executes one command with fresh output buffers.
func (h *harness) run(args ...string) int {
	h.t.Helper()
	h.mu.Lock()
	h.out.Reset()
	h.errb.Reset()
	h.mu.Unlock()
	code := Run(args, h.env())
	h.stdin = ""
	return code
}

func (h *harness) mustRun(args ...string) {
	h.t.Helper()
	if code := h.run(args...); code != 0 {
		h.t.Fatalf("coffer %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, h.out.String(), h.errb.String())
	}
}

// initUnlocked creates the vault and unlocks the agent.
func (h *harness) initUnlocked() {
	h.t.Helper()
	h.secrets = []string{testPass, testPass}
	h.mustRun("init")
	h.initOut = h.out.String() + h.errb.String()
	h.secrets = []string{testPass}
	h.mustRun("unlock")
}

func (h *harness) addToken(name, secret string, extra ...string) {
	h.t.Helper()
	h.stdin = secret + "\n"
	h.mustRun(append([]string{"add", name, "--type", "token", "--stdin"}, extra...)...)
}

func TestInitPrintsRecoveryOnce(t *testing.T) {
	h := newHarness(t)
	h.secrets = []string{testPass, testPass}
	h.mustRun("init")
	all := h.out.String() + h.errb.String()
	keys := recoveryRE.FindAllString(all, -1)
	if len(keys) != 1 {
		t.Fatalf("recovery key shown %d times, want exactly 1:\n%s", len(keys), all)
	}
	if !strings.Contains(all, "fingerprint") {
		t.Errorf("backup-signing fingerprint not shown:\n%s", all)
	}
	vp, _ := store.VaultPath()
	if _, err := os.Stat(vp); err != nil {
		t.Fatalf("vault not created: %v", err)
	}

	// A second init refuses and shows no key.
	h.secrets = []string{testPass, testPass}
	if code := h.run("init"); code != 1 {
		t.Errorf("second init: exit %d, want 1", code)
	}
	if recoveryRE.MatchString(h.out.String() + h.errb.String()) {
		t.Error("second init showed a recovery key")
	}
}

func TestInitMismatchedPassphrase(t *testing.T) {
	h := newHarness(t)
	h.secrets = []string{testPass, testPass + "x"}
	if code := h.run("init"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	vp, _ := store.VaultPath()
	if _, err := os.Stat(vp); err == nil {
		t.Error("vault created despite mismatched passphrases")
	}
}

func TestAddGetToken(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123", "--field", "username=alice")
	h.mustRun("get", "gh")
	if got := h.out.String(); got != "tok-123" {
		t.Errorf("get = %q, want %q (raw, no newline)", got, "tok-123")
	}
	h.mustRun("get", "gh", "--field", "username")
	if got := h.out.String(); got != "alice" {
		t.Errorf("get --field username = %q", got)
	}
	if code := h.run("get", "nope"); code != 1 {
		t.Errorf("get missing: exit %d, want 1", code)
	}
}

func TestGetRefusesTTYWithoutReveal(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.stdoutTTY = true
	if code := h.run("get", "gh"); code == 0 {
		t.Fatal("get to a TTY without --reveal succeeded")
	}
	if strings.Contains(h.out.String()+h.errb.String(), "tok-123") {
		t.Fatal("secret written despite refusal")
	}
	h.mustRun("get", "gh", "--reveal")
	if got := h.out.String(); got != "tok-123\n" {
		t.Errorf("get --reveal = %q", got)
	}
}

func TestRunInjectsEnv(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CLI_TEST_HELPER", "1")
	t.Setenv("TOKEN", "")
	sum := sha256.Sum256([]byte("tok-123"))
	h.mustRun("run", "--env", "TOKEN=gh", "--", exe)
	if want := "present=true sha256=" + hex.EncodeToString(sum[:]); !strings.Contains(h.out.String(), want) {
		t.Errorf("child output %q, want %q", h.out.String(), want)
	}
	if strings.Contains(h.out.String()+h.errb.String(), "tok-123") {
		t.Error("secret leaked to output")
	}
	t.Setenv("COFFER_CLI_TEST_EXIT", "7")
	if code := h.run("run", "--env", "TOKEN=gh", "--", exe); code != 7 {
		t.Errorf("child exit code not propagated: %d", code)
	}
	if code := h.run("run", "--env", "TOKEN=gh"); code != 2 {
		t.Errorf("run without command: exit %d, want 2", code)
	}
}

func TestGitCredentialGet(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123", "--field", "url=https://github.com/org", "--field", "username=alice")
	h.addToken("gl", "tok-456", "--field", "url=https://gitlab.com", "--field", "username=bob")
	h.stdin = "protocol=https\nhost=github.com\n\n"
	h.mustRun("git-credential", "get")
	if got, want := h.out.String(), "username=alice\npassword=tok-123\n"; got != want {
		t.Errorf("git-credential get = %q, want %q", got, want)
	}
	h.stdin = "protocol=https\nhost=github.com\nusername=carol\n\n"
	h.mustRun("git-credential", "get")
	if h.out.String() != "" {
		t.Errorf("username mismatch should print nothing, got %q", h.out.String())
	}
	h.stdin = "protocol=https\nhost=example.org\n\n"
	h.mustRun("git-credential", "get")
	if h.out.String() != "" {
		t.Errorf("no match should print nothing, got %q", h.out.String())
	}
	h.stdin = "protocol=https\nhost=github.com\nusername=alice\npassword=x\n\n"
	h.mustRun("git-credential", "store")
	h.mustRun("git-credential", "erase")
}

func TestLsHidesSecrets(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-secret-123", "--tag", "work", "--field", "username=alice")
	h.addToken("other", "tok-secret-456")
	h.mustRun("ls")
	out := h.out.String()
	if !strings.Contains(out, "gh") || !strings.Contains(out, "other") {
		t.Errorf("ls missing items:\n%s", out)
	}
	h.mustRun("ls", "--tag", "work")
	if strings.Contains(h.out.String(), "other") {
		t.Errorf("ls --tag work shows untagged item:\n%s", h.out.String())
	}
	out += h.out.String()
	h.mustRun("show", "gh")
	out += h.out.String()
	if !strings.Contains(h.out.String(), "alice") {
		t.Errorf("show missing fields:\n%s", h.out.String())
	}
	if strings.Contains(out, "tok-secret") {
		t.Errorf("secret shown by ls/show:\n%s", out)
	}
}

func TestExitCodeDenied(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.presence.deny.Store(true)
	if code := h.run("get", "gh"); code != 3 {
		t.Errorf("get denied: exit %d, want 3", code)
	}
	h.stdin = "x\n"
	if code := h.run("add", "new", "--type", "token", "--stdin"); code != 3 {
		t.Errorf("add denied: exit %d, want 3", code)
	}
	if code := h.run("rm", "gh"); code != 3 {
		t.Errorf("rm denied: exit %d, want 3", code)
	}
}

func TestExitCodeLocked(t *testing.T) {
	h := newHarness(t)
	h.secrets = []string{testPass, testPass}
	h.mustRun("init")
	for _, args := range [][]string{{"ls"}, {"get", "gh"}, {"show", "gh"}} {
		if code := h.run(args...); code != 4 {
			t.Errorf("%v while locked: exit %d, want 4", args, code)
		}
	}
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	h.mustRun("ls")
	h.mustRun("lock")
	if code := h.run("ls"); code != 4 {
		t.Errorf("ls after lock: exit %d, want 4", code)
	}
}

func TestExitCodeUsage(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{{}, {"frobnicate"}, {"get"}, {"add", "x"}, {"ls", "--bogus"}, {"backup"}} {
		if code := h.run(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	h.mustRun("version")
	if !strings.Contains(h.out.String(), "test") {
		t.Errorf("version output %q", h.out.String())
	}
}

func TestWrongPassphrase(t *testing.T) {
	h := newHarness(t)
	h.secrets = []string{testPass, testPass}
	h.mustRun("init")
	h.secrets = []string{"wrong"}
	if code := h.run("unlock"); code != 1 {
		t.Errorf("wrong passphrase: exit %d, want 1", code)
	}
}

func TestStatusLockUnlock(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.mustRun("status")
	if !strings.Contains(h.out.String(), "unlocked") {
		t.Errorf("status:\n%s", h.out.String())
	}
	h.mustRun("lock")
	h.mustRun("status")
	if !strings.Contains(h.out.String(), "locked") || strings.Contains(h.out.String(), "unlocked") {
		t.Errorf("status after lock:\n%s", h.out.String())
	}
}

func TestEditAndRm(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123", "--field", "username=alice")
	h.mustRun("edit", "gh", "--name", "github", "--field", "username=bob", "--tag", "x")
	h.mustRun("show", "github")
	if !strings.Contains(h.out.String(), "bob") || !strings.Contains(h.out.String(), "x") {
		t.Errorf("edit not applied:\n%s", h.out.String())
	}
	h.stdin = "tok-new\n"
	h.mustRun("edit", "github", "--stdin")
	h.mustRun("get", "github")
	if h.out.String() != "tok-new" {
		t.Errorf("secret not replaced: %q", h.out.String())
	}
	if code := h.run("add", "pw", "--type", "password", "--grace", "5", "--stdin"); code != 2 {
		t.Errorf("--grace on a non-ssh item: exit %d, want 2", code)
	}
	h.mustRun("rm", "github")
	if code := h.run("show", "github"); code != 1 {
		t.Errorf("show after rm: exit %d, want 1", code)
	}
}

func TestSSHKeys(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.mustRun("gen-ssh-key", "deploy", "--grace", "10")
	if !strings.HasPrefix(h.out.String(), "ssh-ed25519 ") {
		t.Errorf("gen-ssh-key output %q", h.out.String())
	}
	h.mustRun("show", "deploy")
	if !strings.Contains(h.out.String(), "grace 10") {
		t.Errorf("show deploy:\n%s", h.out.String())
	}
	// Export and re-import the generated key.
	h.mustRun("get", "deploy")
	pemFile := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(pemFile, h.out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustRun("import-ssh-key", "copy", pemFile)
	h.mustRun("show", "copy")
	if !strings.Contains(h.out.String(), "ssh-ed25519") {
		t.Errorf("imported key has no public field:\n%s", h.out.String())
	}
}

func TestCopyClearsClipboard(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.mustRun("copy", "gh")
	if h.clip.writes != 1 || h.clip.cleared != 1 || len(h.clip.data) != 0 {
		t.Errorf("clipboard: writes=%d cleared=%d data=%q", h.clip.writes, h.clip.cleared, h.clip.data)
	}
	// Changed by someone else before the timeout: left alone.
	h.clip.overwriteAfterWrite = true
	h.mustRun("copy", "gh")
	if h.clip.cleared != 1 || string(h.clip.data) != "other" {
		t.Errorf("clipboard cleared although it changed: cleared=%d data=%q", h.clip.cleared, h.clip.data)
	}
	h.clip.overwriteAfterWrite = false
	h.mustRun("copy", "gh", "--no-clear")
	if h.clip.cleared != 1 {
		t.Error("--no-clear cleared the clipboard")
	}
}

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
	h2.mustRun("audit", "verify")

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
	h2.mustRun("audit", "verify")

	// The vault file is gone but this machine knows the vault (counter):
	// a plain restore would roll it back.
	vp, _ := store.VaultPath()
	h2.mustRun("lock")
	h2.mustRun("agent", "stop")
	if err := os.Remove(vp); err != nil {
		t.Fatal(err)
	}
	h2.secrets = []string{rk, testPass, testPass}
	if code := h2.run("restore", out); code != 1 || !strings.Contains(h2.errb.String(), "already uses this vault") {
		t.Errorf("restore of a known vault: exit %d, stderr %q", code, h2.errb.String())
	}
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

func TestNotImplementedStubs(t *testing.T) {
	h := newHarness(t)
	for _, c := range []string{"enroll-request", "enroll-complete"} {
		if code := h.run(c); code != 1 || !strings.Contains(h.errb.String(), "not implemented") {
			t.Errorf("%s: exit %d, stderr %q", c, code, h.errb.String())
		}
	}
}

// fakeClipboard records clipboard use.
type fakeClipboard struct {
	data                []byte
	writes, cleared     int
	gen                 int
	overwriteAfterWrite bool
}

func (c *fakeClipboard) Write(b []byte) (any, error) {
	c.writes++
	c.data = bytes.Clone(b)
	c.gen++
	if c.overwriteAfterWrite {
		c.data = []byte("other")
		c.gen++
		return c.gen - 1, nil
	}
	return c.gen, nil
}

func (c *fakeClipboard) Holds(tok any) bool { return tok == c.gen }

func (c *fakeClipboard) Clear() error {
	c.cleared++
	c.data = nil
	c.gen++
	return nil
}
