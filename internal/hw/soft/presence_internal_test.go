package soft

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"coffer/internal/hw"
)

// A presence prompt without a terminal is ErrUnavailable (never ErrDenied)
// and carries the cause, and the interactive presence says it needs one.
func TestPresenceWithoutTerminal(t *testing.T) {
	old := openTTY
	t.Cleanup(func() { openTTY = old })
	openTTY = func() (*os.File, *os.File, error) {
		return nil, nil, errors.New("open /dev/tty: no such device or address")
	}
	ctx := WithPassphraseVerifier(context.Background(), func([]byte) error { return nil })
	err := NewPresence(false).Confirm(ctx, hw.Prompt{Item: "x"})
	if !errors.Is(err, hw.ErrUnavailable) || errors.Is(err, hw.ErrDenied) {
		t.Fatalf("Confirm without a terminal = %v, want ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "no such device or address") {
		t.Fatalf("Confirm error %q drops the cause", err)
	}
	if !hw.NeedsTerminal(NewPresence(false)) {
		t.Fatal("interactive presence: NeedsTerminal = false")
	}
	if hw.NeedsTerminal(NewPresence(true)) || hw.NeedsTerminal(NewDenyingPresence()) {
		t.Fatal("automatic / denying presence: NeedsTerminal = true")
	}
}

// fakeTTY makes openTTY return two temporary files (in: unused, the
// answers come from readPassword) and treats them as a terminal.
func fakeTTY(t *testing.T, answers ...string) (out func() string) {
	t.Helper()
	oldOpen, oldIs, oldRead := openTTY, isTerminal, readPassword
	t.Cleanup(func() { openTTY, isTerminal, readPassword = oldOpen, oldIs, oldRead })
	dir := t.TempDir()
	outPath := dir + "/out"
	openTTY = func() (*os.File, *os.File, error) {
		in, err := os.Create(dir + "/in")
		if err != nil {
			return nil, nil, err
		}
		o, err := os.OpenFile(outPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			in.Close()
			return nil, nil, err
		}
		return in, o, nil
	}
	isTerminal = func(*os.File) bool { return true }
	readPassword = func(*os.File) ([]byte, error) {
		if len(answers) == 0 {
			return nil, io.EOF
		}
		a := answers[0]
		answers = answers[1:]
		return []byte(a), nil
	}
	return func() string { b, _ := os.ReadFile(outPath); return string(b) }
}

var errWrong = errors.New("wrong passphrase")

func verifier(t *testing.T, want string, seen *[][]byte) func([]byte) error {
	return func(p []byte) error {
		*seen = append(*seen, p) // the slice itself: wiped after the call
		if string(p) == want {
			return nil
		}
		return errWrong
	}
}

// C-01 / P3: the terminal presence approves only on the vault passphrase
// (checked by verify), at most 3 attempts, input wiped; never y/N.
func TestPassphrasePresence(t *testing.T) {
	pr := hw.Prompt{Item: "github", Requester: "/bin/git", Reason: "reveal secret"}
	cases := []struct {
		name    string
		answers []string
		want    error
	}{
		{"right", []string{"secret"}, nil},
		{"y-is-not-enough", []string{"y", "yes", "Y"}, hw.ErrDenied},
		{"third-try", []string{"a", "b", "secret"}, nil},
		{"wrong-x3", []string{"a", "b", "c", "secret"}, hw.ErrDenied},
		{"empty-denies", []string{""}, hw.ErrDenied},
		{"eof-denies", nil, hw.ErrDenied},
	}
	for _, c := range cases {
		out := fakeTTY(t, c.answers...)
		var seen [][]byte
		err := NewPassphrasePresence(verifier(t, "secret", &seen)).Confirm(context.Background(), pr)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if len(seen) > 3 {
			t.Errorf("%s: %d attempts", c.name, len(seen))
		}
		for _, b := range seen {
			for _, x := range b {
				if x != 0 {
					t.Errorf("%s: passphrase input not wiped", c.name)
					break
				}
			}
		}
		if o := out(); !strings.Contains(o, "github") || strings.Contains(o, "[y/N]") {
			t.Errorf("%s: prompt text %q", c.name, o)
		}
	}
	// verify errors that are not "wrong" end the prompt as they are.
	fakeTTY(t, "x")
	err := NewPassphrasePresence(func([]byte) error { return hw.ErrUnavailable }).Confirm(context.Background(), pr)
	if !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("locked vault: %v", err)
	}
	if !hw.NeedsTerminal(NewPassphrasePresence(nil)) {
		t.Fatal("passphrase presence: NeedsTerminal = false")
	}
}

// The interactive presence uses the verifier the agent puts on the
// context; without one it refuses (fail closed, never y/N).
func TestTerminalPresenceUsesContextVerifier(t *testing.T) {
	fakeTTY(t, "secret")
	var seen [][]byte
	ctx := WithPassphraseVerifier(context.Background(), verifier(t, "secret", &seen))
	if err := NewPresence(false).Confirm(ctx, hw.Prompt{Item: "x"}); err != nil || len(seen) != 1 {
		t.Fatalf("with verifier: %v (%d checks)", err, len(seen))
	}
	fakeTTY(t, "y")
	if err := NewPresence(false).Confirm(context.Background(), hw.Prompt{Item: "x"}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("without verifier: %v, want ErrUnavailable", err)
	}
}
