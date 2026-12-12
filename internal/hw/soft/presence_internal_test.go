package soft

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/term"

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
// It also clears the cross-prompt backoff (fakeTTYKeep does not).
func fakeTTY(t *testing.T, answers ...string) (out func() string) {
	t.Helper()
	resetBackoff()
	return fakeTTYKeep(t, answers...)
}

func fakeTTYKeep(t *testing.T, answers ...string) (out func() string) {
	t.Helper()
	oldOpen, oldIs, oldRead, oldFlush := openTTY, isTerminal, readPassword, flushInput
	t.Cleanup(func() { openTTY, isTerminal, readPassword, flushInput = oldOpen, oldIs, oldRead, oldFlush })
	flushInput = func(*os.File) error { return nil }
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

// C-01: the prompt names item, requester and reason, cleaned like an OS
// prompt: no escape sequence or bidi override reaches the terminal.
func TestPassphrasePromptSanitised(t *testing.T) {
	out := fakeTTY(t, "secret")
	var seen [][]byte
	pr := hw.Prompt{Item: "prod\x1b[2K\rgithub\u202e", Requester: "/usr/bin/evil\x1b]0;x\a", Reason: "reveal\x1b[1A secret"}
	if err := NewPassphrasePresence(verifier(t, "secret", &seen)).Confirm(context.Background(), pr); err != nil {
		t.Fatal(err)
	}
	o := out()
	if strings.ContainsAny(o, "\x1b\a\r\u202e") {
		t.Fatalf("prompt carries control or bidi characters: %q", o)
	}
	for _, want := range []string{"prod", "github", "/usr/bin/evil", "reveal"} {
		if !strings.Contains(o, want) {
			t.Fatalf("prompt %q does not name %q", o, want)
		}
	}
}

// C-01: input typed (or injected) before an attempt's prompt is discarded:
// the input queue is flushed before every read.
func TestPassphrasePresenceFlushesInput(t *testing.T) {
	fakeTTY(t, "a", "secret")
	flushes, reads := 0, 0
	oldFlush, oldRead := flushInput, readPassword
	t.Cleanup(func() { flushInput = oldFlush })
	flushInput = func(*os.File) error { flushes++; return nil }
	readPassword = func(f *os.File) ([]byte, error) {
		reads++
		if flushes != reads {
			t.Errorf("read %d before a flush (%d flushes)", reads, flushes)
		}
		return oldRead(f)
	}
	var seen [][]byte
	if err := NewPassphrasePresence(verifier(t, "secret", &seen)).Confirm(context.Background(), hw.Prompt{Item: "x"}); err != nil {
		t.Fatal(err)
	}
	if flushes != 2 {
		t.Fatalf("%d flushes for 2 attempts", flushes)
	}
}

// C-08 (agent side): a prompt cancelled while reading (Ctrl-C on the
// agent, client gone) puts the terminal back as it was (echo on).
func TestPassphrasePresenceRestoresTerminalOnCancel(t *testing.T) {
	fakeTTY(t)
	block := make(chan struct{})
	defer close(block)
	oldGet, oldRestore := getTermState, restoreTermState
	t.Cleanup(func() { getTermState, restoreTermState = oldGet, oldRestore })
	restored := make(chan struct{}, 1)
	getTermState = func(*os.File) (*term.State, error) { return &term.State{}, nil }
	restoreTermState = func(*os.File, *term.State) error { restored <- struct{}{}; return nil }
	readPassword = func(*os.File) ([]byte, error) { <-block; return nil, io.EOF }
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	var seen [][]byte
	err := NewPassphrasePresence(verifier(t, "secret", &seen)).Confirm(ctx, hw.Prompt{Item: "x"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled prompt: %v", err)
	}
	select {
	case <-restored:
	default:
		t.Fatal("terminal state not restored on cancel")
	}
}

// C-01: wrong passphrases count across prompts. After three in a row a
// new prompt is refused (without reading or checking anything) until a
// growing delay has passed, so a process that can trigger prompts and
// inject input cannot guess the passphrase at full speed. A right
// passphrase resets the count.
func TestPassphraseBackoffAcrossPrompts(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	oldNow := now
	t.Cleanup(func() { now = oldNow })
	now = func() time.Time { return clock }
	pr := hw.Prompt{Item: "x"}
	confirm := func(answers ...string) (error, int) {
		fakeTTYKeep(t, answers...)
		var seen [][]byte
		err := NewPassphrasePresence(verifier(t, "secret", &seen)).Confirm(context.Background(), pr)
		return err, len(seen)
	}
	resetBackoff()
	if err, n := confirm("a", "b", "c"); !errors.Is(err, hw.ErrDenied) || n != 3 {
		t.Fatalf("three wrong: %v, %d checks", err, n)
	}
	if err, n := confirm("secret"); !errors.Is(err, hw.ErrDenied) || n != 0 || !strings.Contains(err.Error(), "try again") {
		t.Fatalf("right after three wrong: %v, %d checks; want a refusal without a check", err, n)
	}
	clock = clock.Add(firstBackoff)
	if err, n := confirm("d", "secret"); !errors.Is(err, hw.ErrDenied) || n != 1 {
		t.Fatalf("after the delay, a 4th wrong one: %v, %d checks; want the prompt to end after one check", err, n)
	}
	clock = clock.Add(firstBackoff) // the delay doubled: not yet
	if err, n := confirm("secret"); !errors.Is(err, hw.ErrDenied) || n != 0 {
		t.Fatalf("before the doubled delay: %v, %d checks", err, n)
	}
	clock = clock.Add(firstBackoff)
	if err, _ := confirm("secret"); err != nil {
		t.Fatalf("after the doubled delay: %v", err)
	}
	if err, n := confirm("a", "secret"); err != nil || n != 2 {
		t.Fatalf("after a success the count restarts: %v, %d checks", err, n)
	}
}

// Security review (TOCTOU): concurrent prompts cannot each pass the
// backoff check and verify in parallel. One prompt runs at a time; within
// a backoff window the verifier sees at most maxPassphraseAttempts wrong
// passphrases however many prompts are in flight. A waiting prompt
// honours its context.
func TestConcurrentPromptsShareTheAttemptLimit(t *testing.T) {
	fakeTTY(t)
	clock := time.Unix(2_000_000, 0)
	oldNow := now
	t.Cleanup(func() { now = oldNow })
	now = func() time.Time { return clock }
	readPassword = func(*os.File) ([]byte, error) { return []byte("wrong"), nil }
	var mu sync.Mutex
	calls, inVerify, maxIn := 0, 0, 0
	verify := func([]byte) error {
		mu.Lock()
		calls++
		inVerify++
		maxIn = max(maxIn, inVerify)
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		inVerify--
		mu.Unlock()
		return errWrong
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := NewPassphrasePresence(verify).Confirm(context.Background(), hw.Prompt{Item: "x"}); !errors.Is(err, hw.ErrDenied) {
				t.Errorf("concurrent wrong prompt: %v", err)
			}
		}()
	}
	wg.Wait()
	if calls > maxPassphraseAttempts || maxIn > 1 {
		t.Fatalf("%d verifications (%d at once) by 8 concurrent prompts; want at most %d, one at a time",
			calls, maxIn, maxPassphraseAttempts)
	}
	// A prompt waiting for another one gives up when its context ends.
	promptSem <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := NewPassphrasePresence(verify).Confirm(ctx, hw.Prompt{Item: "x"})
	<-promptSem
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting prompt: %v, want its context's error", err)
	}
}
