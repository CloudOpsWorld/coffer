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
	"coffer/internal/ipc/ipctest"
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

// switchPresence approves unless deny (or unavailable: no terminal) is set.
type switchPresence struct{ deny, unavailable atomic.Bool }

func (p *switchPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	if p.unavailable.Load() {
		return fmt.Errorf("%w: no terminal to ask on: test", hw.ErrUnavailable)
	}
	if p.deny.Load() {
		return hw.ErrDenied
	}
	return nil
}

// harness runs CLI commands in-process against an agent served on a private
// test endpoint, with COFFER_HOME set to a temp dir.
type harness struct {
	selOpt   func(*hw.Selection) // adjusts the selection Env.Backends returns
	t        *testing.T
	home     string
	be       *soft.FakeHardware
	presence *switchPresence
	sock     string

	mu        sync.Mutex
	out, errb bytes.Buffer
	stdin     string
	secrets   []string // queued answers for ReadSecret
	lines     []string // queued answers for ReadLine (before the recovery-key confirmation)
	prompts   []string // every ReadSecret and ReadLine prompt, in order
	stdoutTTY bool
	clip      *fakeClipboard
	initOut   string              // output of init (holds the recovery key)
	confirm   *string             // if set, ReadLine answers this instead of the key's last group
	serverOpt func(*agent.Server) // applied to every agent started
	// noPipedKey: like a release build, refuse to print the recovery key
	// to a non-terminal stdout (C-07); keyFile: where --recovery-key-out
	// wrote it (ReadLine confirms from there).
	noPipedKey bool
	keyFile    string
	stdinTTY   bool // Env.StdinTTY
	// tty, if set, is the terminal ReadSecret, ReadSecretLines, ReadLine
	// and DiscardInput use (instead of secrets and lines).
	tty *fakeTTY

	served chan struct{} // closed when the current agent's Serve has returned and its listener is closed
}

// testEndpoint returns a fresh agent endpoint: a pipe name on Windows,
// else a socket in a short directory (t.TempDir can exceed sun_path on
// macOS).
func testEndpoint(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		b := make([]byte, 6)
		rand.Read(b)
		return "coffer-cli-test-" + hex.EncodeToString(b)
	}
	return filepath.Join(ipctest.Dir(t), "s", "agent.sock")
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessOpt(t, nil)
}

// newHarnessOpt is newHarness with serverOpt applied to its agent.
func newHarnessOpt(t *testing.T, serverOpt func(*agent.Server)) *harness {
	t.Helper()
	home := ipctest.Dir(t) // short: store.SocketPath puts sockets in it (sun_path)
	t.Setenv("COFFER_HOME", home)
	h := &harness{t: t, home: home, be: soft.NewFakeHardware(), presence: &switchPresence{}, clip: &fakeClipboard{},
		serverOpt: serverOpt}
	h.startAgent()
	return h
}

// startAgent starts an in-process agent on a fresh endpoint. A restart
// (after `agent stop` or a restore stopped the previous one) first waits
// for the previous agent to finish: `agent stop` returns once the endpoint
// refuses connections, which is before Serve has returned, written its
// last audit entries and released the endpoint lock.
func (h *harness) startAgent() {
	t := h.t
	if h.served != nil {
		select {
		case <-h.served:
		case <-time.After(10 * time.Second):
			t.Fatal("the previous agent did not stop")
		}
	}
	h.sock = testEndpoint(t)
	l, err := ipc.Listen(h.sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	vp, _ := store.VaultPath()
	srv := &agent.Server{Vault: vp, Socket: h.sock, Listener: l, Backend: h.be, Presence: h.presence,
		Counter: soft.NewCounter(h.home)}
	if h.serverOpt != nil {
		h.serverOpt(srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	h.served = served
	var serveErr error
	go func() {
		serveErr = srv.Serve(ctx)
		l.Close() // waits for Serve's own Close to release the endpoint lock
		// Final audit writes past Serve's bounded wait (slow on a loaded
		// runner) end and close the audit log: the next agent, or the
		// removal of the home directory, finds it closed (Windows).
		if !srv.WaitStopped(30 * time.Second) {
			serveErr = errors.New("the stopped agent's final audit writes did not end: the audit log is still open")
		}
		close(served)
	}()
	t.Cleanup(func() {
		cancel()
		<-served
		if serveErr != nil {
			t.Errorf("Serve: %v", serveErr)
		}
	})
}

func (h *harness) env() *Env {
	e := h.baseEnv()
	if tty := h.tty; tty != nil {
		e.ReadSecret = func(p string) ([]byte, error) {
			h.prompts = append(h.prompts, p)
			l, err := tty.readLine()
			return []byte(l), err
		}
		e.ReadLine = func(p string) (string, error) {
			h.prompts = append(h.prompts, p)
			return tty.readLine()
		}
		e.ReadSecretLines = func(p string, next func([]byte) bool) ([]byte, error) {
			h.prompts = append(h.prompts, p)
			return collectLines(func() ([]byte, error) {
				l, err := tty.readLine()
				return []byte(l), err
			}, next)
		}
		e.DiscardInput = tty.discard
	}
	return e
}

func (h *harness) baseEnv() *Env {
	return &Env{
		Version:   "test",
		Stdin:     strings.NewReader(h.stdin),
		Stdout:    &lockedWriter{mu: &h.mu, w: &h.out},
		Stderr:    &lockedWriter{mu: &h.mu, w: &h.errb},
		StdinTTY:  func() bool { return h.stdinTTY },
		StdoutTTY: func() bool { return h.stdoutTTY },
		ReadSecret: func(prompt string) ([]byte, error) {
			h.prompts = append(h.prompts, prompt)
			if len(h.secrets) == 0 {
				return nil, errors.New("test: no secret queued")
			}
			s := h.secrets[0]
			h.secrets = h.secrets[1:]
			return []byte(s), nil
		},
		ReadLine: func(prompt string) (string, error) {
			h.prompts = append(h.prompts, prompt)
			if len(h.lines) > 0 {
				l := h.lines[0]
				h.lines = h.lines[1:]
				return l, nil
			}
			// Confirmation of the recovery key: echo back its last group.
			if h.confirm != nil {
				return *h.confirm, nil
			}
			h.mu.Lock()
			all := h.out.String() + h.errb.String()
			h.mu.Unlock()
			if h.keyFile != "" {
				b, _ := os.ReadFile(h.keyFile)
				all = string(b)
			}
			keys := recoveryRE.FindAllString(all, -1)
			if len(keys) == 0 {
				return "", errors.New("test: no recovery key shown")
			}
			k := keys[len(keys)-1]
			return k[strings.LastIndexByte(k, '-')+1:], nil
		},
		Backends: func(dir string) hw.Selection {
			sel := hw.Selection{Backend: h.be, Presence: h.presence, Counter: soft.NewCounter(dir),
				PresenceName: "test presence"}
			if h.selOpt != nil {
				h.selOpt(&sel)
			}
			return sel
		},
		Connect:           func() (*agent.Client, error) { return agent.Dial(h.sock) },
		Running:           func() (*agent.Client, error) { return agent.Dial(h.sock) },
		Clipboard:         h.clip,
		ClearAfter:        50 * time.Millisecond,
		RecoveryKeyToPipe: !h.noPipedKey,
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
	if code := h.run("run", "--env", "TOKEN=gh"); code != ExitRunFailed {
		t.Errorf("run without command: exit %d, want %d (C-10)", code, ExitRunFailed)
	}
}

// `run --env X=item:field` releases a secret field through reveal-field
// (prompted and audited as a reveal of that field); a field the item does
// not have is the agent's refusal (ruling P2), never an empty value.
func TestRunEnvSecretField(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.stdin = "pw-secret\n"
	h.mustRun("add", "web", "--type", "password", "--stdin", "--field", "username=bob")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CLI_TEST_HELPER", "1")
	t.Setenv("TOKEN", "")
	h.mustRun("run", "--env", "TOKEN=web:password", "--", exe)
	sum := sha256.Sum256([]byte("pw-secret"))
	if !strings.Contains(h.out.String(), "present=true sha256="+hex.EncodeToString(sum[:])) {
		t.Fatalf("secret field not passed: %q", h.out.String())
	}
	c, err := agent.Dial(h.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	evs, err := c.AuditShow(5)
	if err != nil {
		t.Fatal(err)
	}
	last := evs[len(evs)-1]
	if last.Kind != "reveal" || last.Field != "password" || last.Action != "reveal" || last.Decision != "allow" {
		t.Fatalf("last audit entry: %+v", last)
	}
	// A field that does not exist: the agent's answer, through the client
	// and through run.
	if _, _, err := c.RevealField("web", "nosuch", nil); !errors.Is(err, agent.ErrNotFound) ||
		err.Error() != `not found: item has no field "nosuch"` {
		t.Fatalf("client round trip: %v", err)
	}
	t.Setenv("TOKEN", "")
	if code := h.run("run", "--env", "TOKEN=web:nosuch", "--", exe); code != ExitRunFailed ||
		!strings.Contains(h.errb.String(), `item has no field "nosuch"`) || strings.Contains(h.out.String(), "present=") {
		t.Fatalf("missing field: exit %d, stdout %q, stderr %q", code, h.out.String(), h.errb.String())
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

// An agent that cannot ask for confirmation: exit 5 with the guidance, never
// "denied".
func TestExitCodeNoPresence(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.presence.unavailable.Store(true)
	for _, args := range [][]string{{"get", "gh"}, {"rm", "gh"}} {
		code := h.run(args...)
		if code != ExitNoPresence || !strings.Contains(h.errb.String(), "Run `coffer agent` in a terminal window") ||
			strings.Contains(h.errb.String(), "denied") {
			t.Errorf("%v without presence: exit %d, stderr %q; want 5 with the guidance", args, code, h.errb.String())
		}
	}
}

// With the release (terminal) presence, the default Connect never starts a
// detached agent: it fails with the same guidance (exit 5), and nothing is
// left running.
func TestDefaultConnectRefusesDetachedAgent(t *testing.T) {
	home := ipctest.Dir(t) // the default endpoint is a socket in it: short (sun_path)
	t.Setenv("COFFER_HOME", home)
	e := DefaultEnv("test", func(dir string) hw.Selection {
		return hw.Selection{Backend: soft.NewNone(), Presence: soft.NewPresence(false), Counter: soft.NewCounter(dir)}
	}, false)
	var errb bytes.Buffer
	e.Stderr, e.Stdout = &errb, &bytes.Buffer{}
	if code := Run([]string{"ls"}, e); code != ExitNoPresence || !strings.Contains(errb.String(), "has no terminal") {
		t.Fatalf("ls with terminal presence and no agent: exit %d, stderr %q", code, errb.String())
	}
	if c, err := e.Running(); err == nil {
		c.Close()
		t.Fatal("an agent was started")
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
