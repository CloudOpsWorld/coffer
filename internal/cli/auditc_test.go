package cli

import (
	"os"
	"strings"
	"syscall"
	"testing"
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
