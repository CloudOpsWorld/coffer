package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/store"
	"coffer/internal/transfer"
)

// C-03 / B-02: passwd needs the current passphrase, checked by the agent;
// a wrong one changes nothing and says so.
func TestPasswdNeedsCurrentPassphrase(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	const newPass = "a new and long vault passphrase"
	h.secrets = []string{"not the passphrase", newPass, newPass}
	if code := h.run("passwd"); code != 1 || !strings.Contains(h.errb.String(), "wrong passphrase; nothing was changed") {
		t.Fatalf("passwd with a wrong current passphrase: exit %d, stderr %q", code, h.errb.String())
	}
	h.secrets = []string{testPass, newPass, newPass}
	h.mustRun("passwd")
	h.mustRun("lock")
	h.secrets = []string{testPass}
	if code := h.run("unlock"); code == 0 {
		t.Fatal("the old passphrase still unlocks")
	}
	h.secrets = []string{newPass}
	h.mustRun("unlock")
}

// F-A's sentence about older backups is shown verbatim after rotation; a
// wrong current passphrase rotates nothing.
func TestRotateRecoveryMessage(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.secrets = []string{"not the passphrase"}
	if code := h.run("rotate-recovery"); code != 1 || !strings.Contains(h.errb.String(), "wrong passphrase; nothing was changed") ||
		recoveryRE.MatchString(h.out.String()) {
		t.Fatalf("rotate-recovery with a wrong passphrase: exit %d\nstdout %q\nstderr %q", code, h.out.String(), h.errb.String())
	}
	h.secrets = []string{testPass}
	h.mustRun("rotate-recovery")
	const sentence = "Backups made before this rotation still open with the old recovery key only, and expose the " +
		"secrets as they were at that time, so destroy them or guard them like the old key, and make a new backup " +
		"now; the new key cannot restore them, and nothing saved from now on can be read with the old key."
	out := strings.Join(strings.Fields(h.out.String()), " ")
	if !strings.Contains(out, sentence) || strings.Contains(out, "older backups still need the OLD key") {
		t.Fatalf("rotate-recovery output:\n%s", h.out.String())
	}
}

// C-04: a new passphrase needs at least MinPassphraseLen characters
// (counted as characters, not bytes), for init and passwd alike.
func TestNewPassphraseMinimumLength(t *testing.T) {
	h := newHarness(t)
	short := strings.Repeat("é", MinPassphraseLen-1) // 22 bytes, 11 characters
	h.secrets = []string{short, short}
	if code := h.run("init"); code != 1 || !strings.Contains(h.errb.String(), "at least 12 characters") {
		t.Fatalf("init with an 11-character passphrase: exit %d, stderr %q", code, h.errb.String())
	}
	h.initUnlocked()
	h.secrets = []string{testPass, "1234", "1234"}
	if code := h.run("passwd"); code != 1 || !strings.Contains(h.errb.String(), "at least 12 characters") {
		t.Fatalf("passwd to 1234: exit %d, stderr %q", code, h.errb.String())
	}
	ok := strings.Repeat("é", MinPassphraseLen)
	h.secrets = []string{testPass, ok, ok}
	h.mustRun("passwd")
}

// C-06: Ctrl-C, closing the terminal (SIGHUP; CTRL_CLOSE_EVENT, which Go
// delivers as SIGTERM on Windows) or SIGTERM clears the clipboard at once
// if it still holds the secret, instead of leaving it there.
func TestCopyClearsOnSignal(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	old := copySignals
	t.Cleanup(func() { copySignals = old })
	stopped := false
	copySignals = func() (<-chan os.Signal, func()) {
		ch := make(chan os.Signal, 1)
		ch <- syscall.SIGTERM
		return ch, func() { stopped = true }
	}
	if code := h.run("copy", "gh"); code != 130 {
		t.Fatalf("copy interrupted: exit %d, stderr %q", code, h.errb.String())
	}
	if h.clip.cleared != 1 || len(h.clip.data) != 0 || !stopped || !strings.Contains(h.errb.String(), "clipboard cleared") {
		t.Fatalf("interrupted copy: cleared=%d data=%q stopped=%v stderr %q", h.clip.cleared, h.clip.data, stopped, h.errb.String())
	}
	if !strings.Contains(h.errb.String(), "Ctrl-C clears it now") {
		t.Errorf("copy message does not say Ctrl-C clears: %q", h.errb.String())
	}
	// Changed by someone else meanwhile: left alone, still exit 130.
	h.clip.overwriteAfterWrite = true
	if code := h.run("copy", "gh"); code != 130 || h.clip.cleared != 1 || string(h.clip.data) != "other" {
		t.Fatalf("interrupted copy after a change: exit %d cleared=%d data=%q", code, h.clip.cleared, h.clip.data)
	}
}

// C-07: like a release build, the recovery key is never written to a
// non-terminal stdout (log, pipe, CI); --recovery-key-out FILE writes it
// to a new 0600 file outside the data directory instead. Refusals happen
// before anything is created or rotated.
func TestRecoveryKeyNotToPipe(t *testing.T) {
	h := newHarness(t)
	h.noPipedKey = true
	h.secrets = []string{testPass, testPass}
	if code := h.run("init"); code != 1 || !strings.Contains(h.errb.String(), "--recovery-key-out") ||
		recoveryRE.MatchString(h.out.String()+h.errb.String()) {
		t.Fatalf("init to a pipe: exit %d\nstdout %q\nstderr %q", code, h.out.String(), h.errb.String())
	}
	vp, _ := store.VaultPath()
	if _, err := os.Stat(vp); !os.IsNotExist(err) {
		t.Fatalf("vault created although the key could not be shown: %v", err)
	}
	// Refused targets: an existing file, a file in the data directory.
	exists := filepath.Join(t.TempDir(), "exists.txt")
	os.WriteFile(exists, []byte("x"), 0o600)
	for _, bad := range []string{exists, filepath.Join(h.home, "key.txt")} {
		h.secrets = []string{testPass, testPass}
		if code := h.run("init", "--recovery-key-out", bad); code != 1 {
			t.Fatalf("init --recovery-key-out %s: exit %d", bad, code)
		}
		if _, err := os.Stat(vp); !os.IsNotExist(err) {
			t.Fatalf("vault created with a refused key file %s", bad)
		}
	}
	h.keyFile = filepath.Join(t.TempDir(), "recovery.txt")
	h.secrets = []string{testPass, testPass}
	h.mustRun("init", "--recovery-key-out", h.keyFile)
	b, err := os.ReadFile(h.keyFile)
	if err != nil || !recoveryRE.Match(b) || recoveryRE.MatchString(h.out.String()+h.errb.String()) {
		t.Fatalf("key file %q (%v); output %q", b, err, h.out.String())
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(h.keyFile); fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %v", fi.Mode().Perm())
		}
	}
	h.secrets = []string{testPass}
	h.mustRun("unlock")
	// rotate-recovery: refused before the agent rotates anything.
	h.secrets = []string{testPass}
	if code := h.run("rotate-recovery"); code != 1 || !strings.Contains(h.errb.String(), "--recovery-key-out") {
		t.Fatalf("rotate-recovery to a pipe: exit %d, stderr %q", code, h.errb.String())
	}
	if len(h.secrets) != 1 {
		t.Fatal("rotate-recovery asked for the passphrase before refusing")
	}
	h.keyFile = filepath.Join(t.TempDir(), "recovery2.txt")
	h.mustRun("rotate-recovery", "--recovery-key-out", h.keyFile)
	if b2, _ := os.ReadFile(h.keyFile); !recoveryRE.Match(b2) || string(b2) == string(b) {
		t.Fatalf("rotated key file %q", b2)
	}
}

// C-10: `coffer run` passes the child's exit code through, so its own
// failures use codes a child rarely means: 125 (coffer failed; the
// message says why), 126 (cannot execute), 127 (command not found). The
// help lists every exit code.
func TestRunExitCodesAndHelp(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	if code := h.run("run", "--env", "T=nosuch", "--", "x"); code != 125 || !strings.Contains(h.errb.String(), "no such item") {
		t.Fatalf("run with a missing item: exit %d, stderr %q", code, h.errb.String())
	}
	if code := h.run("run", "--env", "T=gh", "--", "coffer-no-such-command-xyz"); code != 127 {
		t.Fatalf("run of a missing command: exit %d, stderr %q", code, h.errb.String())
	}
	h.mustRun("lock")
	if code := h.run("run", "--env", "T=gh", "--", "x"); code != 125 || !strings.Contains(h.errb.String(), "locked") {
		t.Fatalf("run while locked: exit %d, stderr %q", code, h.errb.String())
	}
	h.mustRun("help")
	for _, want := range []string{"exit codes:", "6 ", "locked out", "125", "127"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("help lacks %q:\n%s", want, h.out.String())
		}
	}
}

// C-11: NAME=item:field is split at the last ':', but item names may hold
// ':'. An item named like the whole reference is used as such; if both
// readings exist, run refuses instead of guessing.
func TestRunEnvSpecColonInItemName(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CLI_TEST_HELPER", "1")
	t.Setenv("TOKEN", "")
	h.addToken("svc:prod", "tok-prod")
	h.mustRun("run", "--env", "TOKEN=svc:prod", "--", exe)
	sum := sha256.Sum256([]byte("tok-prod"))
	if !strings.Contains(h.out.String(), hex.EncodeToString(sum[:])) {
		t.Fatalf("item svc:prod not used: %q", h.out.String())
	}
	h.addToken("db", "tok-db", "--field", "prod=metadata")
	h.addToken("db:prod", "tok-dbprod")
	if code := h.run("run", "--env", "TOKEN=db:prod", "--", exe); code != ExitRunFailed || !strings.Contains(h.errb.String(), "ambiguous") {
		t.Fatalf("ambiguous reference: exit %d, stderr %q", code, h.errb.String())
	}
	h.addToken("cfg", "tok-cfg", "--field", "user=alice")
	h.mustRun("run", "--env", "TOKEN=cfg:user", "--", exe)
	sum = sha256.Sum256([]byte("alice"))
	if !strings.Contains(h.out.String(), hex.EncodeToString(sum[:])) {
		t.Fatalf("field cfg:user not used: %q", h.out.String())
	}
}

// unavailableHW is a hardware backend that cannot create a key now
// (Windows Hello not set up, a transient TPM error).
type unavailableHW struct{ *soft.FakeHardware }

func (unavailableHW) Enroll([]byte) ([]byte, error) {
	return nil, fmt.Errorf("%w: Windows Hello refused to prompt", hw.ErrUnavailable)
}

// C-12: when the hardware backend cannot make a key, the fallback to
// passphrase-only protection is never silent: a terminal user is asked,
// a script needs --allow-weak, and otherwise nothing is created.
func TestWeakFallbackNeedsConsent(t *testing.T) {
	h := newHarness(t)
	h.selOpt = func(s *hw.Selection) { s.Backend, s.Fallback = unavailableHW{h.be}, soft.NewNone() }
	vp, _ := store.VaultPath()
	h.secrets = []string{testPass, testPass}
	if code := h.run("init"); code != 1 || !strings.Contains(h.errb.String(), "--allow-weak") {
		t.Fatalf("init without a terminal or --allow-weak: exit %d, stderr %q", code, h.errb.String())
	}
	if _, err := os.Stat(vp); !os.IsNotExist(err) {
		t.Fatal("a passphrase-only vault was created without consent")
	}
	h.stdinTTY = true
	no := "n"
	h.confirm = &no
	h.secrets = []string{testPass, testPass}
	if code := h.run("init"); code != 1 {
		t.Fatalf("init, user answered no: exit %d, stderr %q", code, h.errb.String())
	}
	if _, err := os.Stat(vp); !os.IsNotExist(err) {
		t.Fatal("a passphrase-only vault was created after the user said no")
	}
	h.stdinTTY, h.confirm = false, nil
	h.secrets = []string{testPass, testPass}
	h.mustRun("init", "--allow-weak")
	if !strings.Contains(h.errb.String(), "passphrase-only") {
		t.Fatalf("no warning: %q", h.errb.String())
	}
	for _, cmd := range []string{"restore", "enroll-request", "enroll-complete"} {
		h.run(cmd, "--help")
		if !strings.Contains(h.errb.String(), "-allow-weak") {
			t.Errorf("%s has no --allow-weak", cmd)
		}
	}
}

// C-13: --code-file is checked before the request is created: never in
// the data directory, never an existing file (or a planted link).
func TestEnrollRequestCodeFileChecked(t *testing.T) {
	h := newHarness(t)
	counter := filepath.Join(h.home, "counter2.json")
	exists := filepath.Join(t.TempDir(), "code.txt")
	os.WriteFile(exists, []byte("keep"), 0o600)
	for _, bad := range []string{counter, filepath.Join(h.home, "pending-enroll"), exists} {
		if code := h.run("enroll-request", "--code-file", bad); code != 1 {
			t.Fatalf("enroll-request --code-file %s: exit %d", bad, code)
		}
		if _, _, err := transfer.PendingStatus(); !errors.Is(err, transfer.ErrNoRequest) {
			t.Fatalf("a request was created for the refused code file %s: %v", bad, err)
		}
	}
	if b, _ := os.ReadFile(exists); string(b) != "keep" {
		t.Fatal("existing file overwritten")
	}
	good := filepath.Join(t.TempDir(), "code.txt")
	h.mustRun("enroll-request", "--code-file", good)
	if b, err := os.ReadFile(good); err != nil || len(b) < 20 {
		t.Fatalf("code file %q %v", b, err)
	}
}

// C-14: a secret the clipboard cannot carry unchanged (NUL, invalid
// UTF-8) is not copied, rather than silently truncated or altered.
func TestCopyRefusesUnrepresentableSecret(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("nul", "ab\x00cd")
	h.addToken("bin", "ab\xffcd")
	for _, name := range []string{"nul", "bin"} {
		if code := h.run("copy", name); code != 1 || !strings.Contains(h.errb.String(), "NOT copied") {
			t.Fatalf("copy %s: exit %d, stderr %q", name, code, h.errb.String())
		}
	}
	if h.clip.writes != 0 {
		t.Fatalf("%d clipboard writes", h.clip.writes)
	}
}
