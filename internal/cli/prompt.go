package cli

import (
	"bytes"
	"coffer/internal/clipboard"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/term"

	"coffer/internal/agent"
	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

// maxSecret bounds a secret read from a terminal or stdin.
const maxSecret = 1 << 20

// DefaultEnv wires the CLI to the real terminal, agent and clipboard.
// backends supplies the hardware selection (platform.Select in release
// builds).
// With pipedSecrets (test-hook builds only) secrets and confirmations are
// read as lines from a non-terminal stdin instead of the terminal.
func DefaultEnv(version string, backends func(dir string) hw.Selection, pipedSecrets bool) *Env {
	isTTY := func(f *os.File) func() bool {
		return func() bool { return term.IsTerminal(int(f.Fd())) }
	}
	e := &Env{
		Version:   version,
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		StdinTTY:  isTTY(os.Stdin),
		StdoutTTY: isTTY(os.Stdout),
		Backends:  backends,
		Connect: func() (*agent.Client, error) {
			// Never auto-start an agent whose presence prompts need a
			// terminal it would not have (agent.EnsureRunning); an OS
			// presence (Windows Hello, LocalAuthentication, fprintd/PIN)
			// asks from a detached agent, so one may be started.
			dir, err := store.Dir()
			if err != nil {
				return nil, err
			}
			return agent.EnsureRunning(backends(dir).Presence)
		},
		Running: func() (*agent.Client, error) {
			n, err := store.SocketPath()
			if err != nil {
				return nil, err
			}
			return agent.Dial(n)
		},
		Clipboard:         clipboard.System(),
		ClearAfter:        30 * time.Second,
		RecoveryKeyToPipe: pipedSecrets,
	}
	e.AskPIN = defaultAskPIN
	e.ReadSecret = func(prompt string) ([]byte, error) {
		if pipedSecrets && !e.StdinTTY() {
			return readLineBytes(os.Stdin)
		}
		in, closeIn, err := terminal()
		if err != nil {
			return nil, err
		}
		defer closeIn()
		fmt.Fprint(os.Stderr, prompt)
		b, err := readSecretRestoring(int(in.Fd()), term.ReadPassword)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			secmem.Wipe(b)
			return nil, fmt.Errorf("read from terminal: %w", err)
		}
		return b, nil
	}
	e.ReadLine = func(prompt string) (string, error) {
		if pipedSecrets && !e.StdinTTY() {
			b, err := readLineBytes(os.Stdin)
			return string(b), err
		}
		in, closeIn, err := terminal()
		if err != nil {
			return "", err
		}
		defer closeIn()
		fmt.Fprint(os.Stderr, prompt)
		b, err := readLineBytes(in)
		return string(b), err
	}
	e.ReadSecretLines = func(prompt string, next func([]byte) bool) ([]byte, error) {
		if pipedSecrets && !e.StdinTTY() {
			return collectLines(func() ([]byte, error) { return readLineBytes(os.Stdin) }, next)
		}
		in, closeIn, err := terminal()
		if err != nil {
			return nil, err
		}
		defer closeIn()
		fmt.Fprint(os.Stderr, prompt)
		b, err := readSecretRestoring(int(in.Fd()), func(fd int) ([]byte, error) { return readLinesNoEcho(fd, in, next) })
		fmt.Fprintln(os.Stderr)
		if err != nil {
			secmem.Wipe(b)
			return nil, fmt.Errorf("read from terminal: %w", err)
		}
		return b, nil
	}
	e.DiscardInput = func() bool {
		if pipedSecrets && !e.StdinTTY() {
			return false
		}
		in, closeIn, err := terminal()
		if err != nil {
			return false
		}
		defer closeIn()
		return discardTerminalInput(int(in.Fd()))
	}
	return e
}

// getTermState, restoreTermState and exitProcess are variables for tests.
var (
	getTermState     = term.GetState
	restoreTermState = term.Restore
	exitProcess      = os.Exit
)

// readSecretRestoring runs read (term.ReadPassword: echo off) on terminal
// fd. Ctrl-C or SIGTERM meanwhile would end the process with echo still
// off (audit C-08); instead the terminal state from before the read is
// restored and the process exits with 130.
func readSecretRestoring(fd int, read func(int) ([]byte, error)) ([]byte, error) {
	st, stErr := getTermState(fd)
	sig, stop := copySignals()
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			if stErr == nil {
				_ = restoreTermState(fd, st)
			}
			fmt.Fprintln(os.Stderr)
			exitProcess(130)
		case <-done:
		}
	}()
	b, err := read(fd)
	close(done)
	stop()
	return b, err
}

// terminal returns stdin if it is a terminal, else the controlling terminal
// (/dev/tty, CONIN$), so prompts work while stdin carries data.
func terminal() (*os.File, func(), error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return os.Stdin, func() {}, nil
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil || !term.IsTerminal(int(f.Fd())) {
		if f != nil {
			f.Close()
		}
		return nil, nil, errors.New("this needs a terminal for input")
	}
	return f, func() { f.Close() }, nil
}

// readLineBytes reads one line from r a byte at a time (no read-ahead, so
// later readers of r see the rest, and no unwiped buffers), without its
// "\n" / "\r\n". EOF after some bytes ends the line.
func readLineBytes(r io.Reader) ([]byte, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			if len(buf) >= maxSecret {
				secmem.Wipe(buf)
				return nil, errors.New("input line too long")
			}
			buf = appendWiping(buf, one[0])
			continue
		}
		if err == io.EOF && len(buf) > 0 {
			break
		}
		if err != nil {
			secmem.Wipe(buf)
			if err == io.EOF {
				return nil, errors.New("no input")
			}
			return nil, err
		}
	}
	one[0] = 0
	return bytes.TrimSuffix(buf, []byte("\r")), nil
}

// collectLines calls read for lines until next, called with each line,
// reports that no more are needed, and returns them joined by "\n" (at
// most maxSecret bytes). Each line is wiped once copied; so is a buffer
// that is outgrown.
func collectLines(read func() ([]byte, error), next func([]byte) bool) ([]byte, error) {
	var v []byte
	for first := true; ; first = false {
		line, err := read()
		if err != nil {
			secmem.Wipe(v)
			return nil, err
		}
		more := next(line)
		if first {
			v = line
		} else {
			if len(v)+1+len(line) > maxSecret {
				secmem.Wipe(v)
				secmem.Wipe(line)
				return nil, errors.New("input too long")
			}
			v = appendLine(v, line)
			secmem.Wipe(line)
		}
		if !more {
			return v, nil
		}
	}
}

// appendWiping appends c, wiping the old backing array when it grows.
func appendWiping(buf []byte, c byte) []byte {
	if len(buf) == cap(buf) {
		n := make([]byte, len(buf), max(2*cap(buf), 64))
		copy(n, buf)
		secmem.Wipe(buf)
		buf = n
	}
	return append(buf, c)
}

// readAllSecret reads all of r (at most maxSecret bytes) into a buffer it
// wipes on growth, and strips one trailing newline.
func readAllSecret(r io.Reader) ([]byte, error) {
	buf := make([]byte, 0, 512)
	for {
		if len(buf) == cap(buf) {
			if len(buf) >= maxSecret {
				secmem.Wipe(buf)
				return nil, errors.New("secret too large")
			}
			n := make([]byte, len(buf), 2*cap(buf))
			copy(n, buf)
			secmem.Wipe(buf)
			buf = n
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			secmem.Wipe(buf)
			return nil, err
		}
	}
	buf = bytes.TrimSuffix(buf, []byte("\n"))
	buf = bytes.TrimSuffix(buf, []byte("\r"))
	return buf, nil
}

// MinPassphraseLen is the minimum length of a new vault passphrase, in
// characters (audit C-04). On a passphrase-only vault (known limitations
// §2) the passphrase alone protects a copied vault file against offline
// guessing; Argon2id slows each guess but cannot rescue a short one.
const MinPassphraseLen = 12

// readNewPassphrase asks twice for a new passphrase (at least
// MinPassphraseLen characters). The caller wipes it.
func readNewPassphrase(e *Env, what string) ([]byte, error) {
	p1, err := e.ReadSecret(fmt.Sprintf("New %s: ", what))
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, errors.New("empty passphrase")
	}
	if n := utf8.RuneCount(p1); n < MinPassphraseLen {
		secmem.Wipe(p1)
		return nil, fmt.Errorf("the passphrase is too short (%d characters): use at least %d characters, "+
			"for example several random words; where no hardware key protects the vault it is all that "+
			"protects a copy of the vault file", n, MinPassphraseLen)
	}
	p2, err := e.ReadSecret(fmt.Sprintf("Repeat %s: ", what))
	if err != nil {
		secmem.Wipe(p1)
		return nil, err
	}
	defer secmem.Wipe(p2)
	if subtle.ConstantTimeCompare(p1, p2) != 1 {
		secmem.Wipe(p1)
		return nil, errors.New("the passphrases do not match")
	}
	return p1, nil
}

// readRecoveryKey asks for the recovery key. All whitespace (spaces, tabs,
// line breaks from pasting) counts as a group separator. The caller wipes it.
func readRecoveryKey(e *Env) (*recovery.Key, error) {
	b, err := e.ReadSecret("Recovery key: ")
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(b)
	for i, c := range b {
		switch c {
		case '\r', '\n', '\t', '\v', '\f':
			b[i] = ' '
		}
	}
	rk, err := recovery.Parse(aliasString(b))
	switch {
	case errors.Is(err, recovery.ErrChecksum):
		return nil, errors.New("recovery key checksum mismatch: a group is mistyped (the last group is a checksum)")
	case errors.Is(err, recovery.ErrFormat):
		return nil, errors.New("not a recovery key (bad format: expected 14 groups of 4 letters/digits 2-7)")
	case err != nil:
		return nil, err
	}
	return rk, nil
}

// aliasString views b as a string without copying, for passing secret bytes
// to an API taking a string that does not retain it (recovery.Parse); b is
// wiped afterwards, leaving no unwipeable copy.
func aliasString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// lastGroup returns the last dash-separated group of a displayed recovery key.
func lastGroup(display []byte) []byte {
	return display[bytes.LastIndexByte(display, '-')+1:]
}

// confirmLastGroup asks the user to type back the last group of the recovery
// key just shown (up to 3 tries), proving it was written down.
func confirmLastGroup(e *Env, display []byte) error {
	want := lastGroup(display)
	for try := 0; try < 3; try++ {
		got, err := e.ReadLine("Type the LAST group of the recovery key to confirm you saved it: ")
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(got))), want) == 1 {
			return nil
		}
		fmt.Fprintln(e.Stderr, "That does not match. Check what you wrote down.")
	}
	return errors.New("recovery key not confirmed")
}
