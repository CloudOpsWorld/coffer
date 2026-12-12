// Package soft is the software implementation of the hw interfaces, plus test
// doubles (FakeHardware, DenyingPresence).
package soft

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"golang.org/x/term"

	"coffer/internal/crypto/sym"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

// Default returns the software backend set for the config directory dir.
// (Lives here rather than in package hw to avoid an import cycle.)
func Default(dir string) (hw.Backend, hw.Presence, hw.Counter) {
	return NewNone(), NewPresence(false), NewCounter(dir)
}

// ---- None backend ----

// The none backend is registered so vault.Open can resolve a "none" device
// slot whatever the caller's default backend is. (FakeHardware is a test
// double and is never registered here: slot names come from an
// unauthenticated header.)
func init() {
	hw.Register("none", func(string) (hw.Backend, error) { return NewNone(), nil })
}

type none struct{}

// NewNone returns a backend with no device secret (passphrase only).
func NewNone() hw.Backend { return none{} }

func (none) Name() string                             { return "none" }
func (none) Strength() hw.Strength                    { return hw.StrengthNone }
func (none) Enroll([]byte) ([]byte, error)            { return []byte{}, nil }
func (none) Secret([]byte, hw.Prompt) ([]byte, error) { return []byte{}, nil }
func (none) Delete([]byte) error                      { return nil }

// ---- Fake hardware (test double) ----

// FakeHardware simulates a hardware key: secrets are deterministic per handle
// but derived from a per-instance random master key, so they cannot be
// computed from the handle alone.
type FakeHardware struct {
	mu     sync.Mutex
	master []byte
	live   map[string]bool
	reqKey map[string]bool // handles enrolled with hw.PendingEnrollKeyID
	calls  []string
}

// NewFakeHardware returns a new fake with a fresh random master key.
func NewFakeHardware() *FakeHardware {
	m := make([]byte, 32)
	if _, err := rand.Read(m); err != nil {
		panic(err)
	}
	return &FakeHardware{master: m, live: map[string]bool{}, reqKey: map[string]bool{}}
}

func (f *FakeHardware) Name() string          { return "fake-hardware" }
func (f *FakeHardware) Strength() hw.Strength { return hw.StrengthHardware }

func (f *FakeHardware) rec(s string) { f.calls = append(f.calls, s) }

// Calls returns a copy of the recorded call log (never contains secrets).
func (f *FakeHardware) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *FakeHardware) Enroll(vaultID []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("Enroll")
	h := make([]byte, 16)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	f.live[string(h)] = true
	if bytes.Equal(vaultID, hw.PendingEnrollKeyID()) {
		f.reqKey[string(h)] = true
	}
	return h, nil
}

func (f *FakeHardware) Secret(handle []byte, p hw.Prompt) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("Secret:" + p.Item)
	if !f.live[string(handle)] {
		return nil, errors.New("soft: unknown or deleted handle")
	}
	return sym.Derive(f.master, "fake hw", handle), nil
}

// KeyID names the key handle refers to (the one Delete deletes): the
// handle itself for the fake.
func (f *FakeHardware) KeyID(handle []byte) (string, error) {
	if len(handle) == 0 {
		return "", errors.New("soft: empty handle")
	}
	return string(handle), nil
}

func (f *FakeHardware) Delete(handle []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("Delete")
	delete(f.live, string(handle))
	delete(f.reqKey, string(handle))
	return nil
}

// DeleteRequestKey implements hw.RequestKeyDeleter: it deletes handle only
// if Enroll made it for hw.PendingEnrollKeyID.
func (f *FakeHardware) DeleteRequestKey(handle []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("DeleteRequestKey")
	if !f.reqKey[string(handle)] {
		return hw.ErrNotRequestKey
	}
	delete(f.live, string(handle))
	delete(f.reqKey, string(handle))
	return nil
}

// ---- Presence ----

type presence struct{ auto bool }

// NewPresence returns a Presence. auto=true approves immediately (tests);
// otherwise it is the terminal presence: it asks for the vault passphrase
// on the agent's controlling terminal (see NewPassphrasePresence), checked
// by the verifier the agent puts on the Confirm context
// (WithPassphraseVerifier). Without a verifier it refuses with
// ErrUnavailable: a bare y/N keystroke is never an approval (C-01).
func NewPresence(auto bool) hw.Presence { return presence{auto: auto} }

type denying struct{}

// NewDenyingPresence returns a Presence that always denies.
func NewDenyingPresence() hw.Presence { return denying{} }

func (denying) Confirm(ctx context.Context, _ hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return hw.ErrDenied
}

// NeedsTerminal: the interactive prompt asks on the agent's own terminal
// (hw.TerminalPresence); the automatic one (tests) needs none.
func (p presence) NeedsTerminal() bool { return !p.auto }

func (p presence) Confirm(ctx context.Context, pr hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.auto {
		return nil
	}
	verify := PassphraseVerifier(ctx)
	if verify == nil {
		return fmt.Errorf("%w: the terminal prompt needs the vault passphrase check, which only the agent provides", hw.ErrUnavailable)
	}
	return NewPassphrasePresence(verify).Confirm(ctx, pr)
}

type verifierKey struct{}

// WithPassphraseVerifier returns ctx carrying verify, which the terminal
// presence (NewPresence(false)) uses to check the passphrase typed as the
// approval. The agent binds it to its open vault (P3): this is how a
// presence chosen before any vault was open gets the passphrase check.
func WithPassphraseVerifier(ctx context.Context, verify func(pass []byte) error) context.Context {
	return context.WithValue(ctx, verifierKey{}, verify)
}

// PassphraseVerifier returns the verifier on ctx, or nil.
func PassphraseVerifier(ctx context.Context) func(pass []byte) error {
	v, _ := ctx.Value(verifierKey{}).(func(pass []byte) error)
	return v
}

// maxPassphraseAttempts bounds the attempts within one prompt.
const maxPassphraseAttempts = 3

type passphrasePresence struct{ verify func(pass []byte) error }

// NewPassphrasePresence returns a terminal presence that approves only when
// the vault passphrase is typed (echo off) on the controlling terminal and
// verify accepts it (C-01, P3). At most maxPassphraseAttempts per prompt;
// every input is wiped after the check. Empty input or end of input
// denies; three wrong passphrases are ErrDenied ("wrong passphrase").
//
// verify returns nil for the right passphrase. An error matching
// hw.ErrUnavailable, hw.ErrDenied or *hw.LockoutError ends the prompt with
// that error (vault locked, backend refused, lockout); any other error
// counts as a wrong passphrase.
func NewPassphrasePresence(verify func(pass []byte) error) hw.Presence {
	return passphrasePresence{verify: verify}
}

// NeedsTerminal: always (it reads the agent's own terminal).
func (passphrasePresence) NeedsTerminal() bool { return true }

// openTTY opens the controlling terminal (a variable for tests).
var openTTY = func() (in, out *os.File, err error) {
	inName, outName := "/dev/tty", "/dev/tty"
	if runtime.GOOS == "windows" {
		inName, outName = "CONIN$", "CONOUT$"
	}
	in, err = os.OpenFile(inName, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	out, err = os.OpenFile(outName, os.O_RDWR, 0)
	if err != nil {
		in.Close()
		return nil, nil, err
	}
	return in, out, nil
}

// isTerminal, readPassword, flushInput and the terminal-state functions
// are variables for tests. readPassword reads one line with echo off; the
// caller wipes the result.
var (
	isTerminal       = func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
	readPassword     = func(f *os.File) ([]byte, error) { return term.ReadPassword(int(f.Fd())) }
	flushInput       = flushTTYInput
	getTermState     = func(f *os.File) (*term.State, error) { return term.GetState(int(f.Fd())) }
	restoreTermState = func(f *os.File, st *term.State) error { return term.Restore(int(f.Fd()), st) }
	now              = time.Now
)

// Cross-prompt backoff (C-01). Wrong passphrases are counted across
// prompts, process-wide; a right one resets the count. From the
// maxPassphraseAttempts-th wrong one in a row, the next attempt is
// allowed only after a delay that starts at firstBackoff and doubles with
// every further wrong one, up to maxBackoff. A process that can trigger
// prompts and type into the terminal therefore gets a few guesses, then
// one per delay; it cannot guess at full speed.
const (
	firstBackoff = 30 * time.Second
	maxBackoff   = 15 * time.Minute
)

var backoff struct {
	mu    sync.Mutex
	fails int
	until time.Time
}

func resetBackoff() {
	backoff.mu.Lock()
	backoff.fails, backoff.until = 0, time.Time{}
	backoff.mu.Unlock()
}

// backoffWait returns how long until the next attempt is allowed (0: now).
func backoffWait() time.Duration {
	backoff.mu.Lock()
	defer backoff.mu.Unlock()
	if d := backoff.until.Sub(now()); d > 0 {
		return d
	}
	return 0
}

// recordAttempt counts a wrong passphrase (ok=false) or resets the count.
func recordAttempt(ok bool) {
	backoff.mu.Lock()
	defer backoff.mu.Unlock()
	if ok {
		backoff.fails, backoff.until = 0, time.Time{}
		return
	}
	backoff.fails++
	if backoff.fails < maxPassphraseAttempts {
		return
	}
	d := firstBackoff
	for i := maxPassphraseAttempts; i < backoff.fails && d < maxBackoff; i++ {
		d *= 2
	}
	backoff.until = now().Add(min(d, maxBackoff))
}

// promptSem lets one passphrase prompt run at a time, process-wide, from
// its first backoff check through the recording of its last attempt
// (security review, TOCTOU): concurrent prompts would otherwise each pass
// the backoff check and verify in parallel. A waiting prompt honours its
// context. It also keeps two prompts from sharing the terminal.
var promptSem = make(chan struct{}, 1)

func backoffError(d time.Duration) error {
	return fmt.Errorf("%w: too many wrong passphrases at the terminal prompt; try again in %s", hw.ErrDenied,
		d.Round(time.Second))
}

// promptLimit bounds the prompt line, in UTF-16 units (as macOS's).
const promptLimit = 512

func (p passphrasePresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.verify == nil {
		return fmt.Errorf("%w: no passphrase verifier", hw.ErrUnavailable)
	}
	select {
	case promptSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-promptSem }()
	in, out, err := openTTY()
	if err != nil {
		return fmt.Errorf("%w: no terminal to ask on: %v", hw.ErrUnavailable, err)
	}
	defer out.Close()
	defer in.Close()
	if !isTerminal(in) {
		return fmt.Errorf("%w: %s is not a terminal", hw.ErrUnavailable, in.Name())
	}
	// The same text an OS prompt shows: every field cleaned (no escape
	// sequence or bidi override reaches the terminal), the requester kept.
	fmt.Fprintf(out, "\n%s\n", hw.ComposePrompt(pr, promptLimit))
	for i := 0; i < maxPassphraseAttempts; i++ {
		if d := backoffWait(); d > 0 {
			err := backoffError(d)
			fmt.Fprintf(out, "coffer: refused: too many wrong passphrases; try again in %s\n", d.Round(time.Second))
			return err
		}
		fmt.Fprint(out, "Type the vault passphrase to approve (empty input denies): ")
		// Drop anything typed (or injected) before this prompt was shown.
		_ = flushInput(in)
		pass, err := readTTYPassword(ctx, in)
		fmt.Fprintln(out)
		if err != nil {
			secmem.Wipe(pass)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("%w: no answer (end of input)", hw.ErrDenied)
			}
			return fmt.Errorf("%w: reading the passphrase: %v", hw.ErrUnavailable, err)
		}
		if len(pass) == 0 {
			return fmt.Errorf("%w: no passphrase given", hw.ErrDenied)
		}
		verr := p.verify(pass)
		secmem.Wipe(pass)
		var le *hw.LockoutError
		switch {
		case verr == nil:
			recordAttempt(true)
			return nil
		case errors.Is(verr, hw.ErrUnavailable), errors.Is(verr, hw.ErrDenied), errors.As(verr, &le):
			return verr
		}
		recordAttempt(false)
		fmt.Fprintln(out, "coffer: wrong passphrase")
	}
	return fmt.Errorf("%w: wrong passphrase", hw.ErrDenied)
}

// readTTYPassword reads one passphrase from in, giving up when ctx ends:
// the terminal's state from before the read is put back (term.ReadPassword
// turned echo off and only restores it when its read returns), in is
// closed to unblock the read, and a late answer is wiped.
func readTTYPassword(ctx context.Context, in *os.File) ([]byte, error) {
	type res struct {
		b   []byte
		err error
	}
	st, stErr := getTermState(in)
	ch := make(chan res, 1)
	go func() {
		b, err := readPassword(in)
		ch <- res{b, err}
	}()
	select {
	case <-ctx.Done():
		if stErr == nil {
			_ = restoreTermState(in, st)
		}
		in.Close() // best effort to unblock the reader
		go func() { secmem.Wipe((<-ch).b) }()
		return nil, ctx.Err()
	case r := <-ch:
		return r.b, r.err
	}
}

// ---- Counter ----

type counter struct {
	mu     sync.Mutex
	path   string // counter2.json: the machine counter
	legacy string // counter.json: the Plan 1 per-vault counters (read only)
}

// counterFile is the content of counter2.json.
type counterFile struct {
	Value uint64 `json:"value"`
}

// NewCounter returns the software machine counter (hw.Counter v2): the
// value lives in counter2.json in dir as {"value": N}, replaced atomically
// on every Increment, and is reported as StrengthSoftware. The Plan 1
// per-vault counter.json in dir is only read, for migration
// (hw.LegacyCounter).
//
// Precondition: Increment is a read-modify-write of counter2.json and is
// only safe while the caller holds store.Lock on the vault path (the vault
// does on every save).
func NewCounter(dir string) hw.Counter {
	return &counter{path: filepath.Join(dir, "counter2.json"), legacy: filepath.Join(dir, "counter.json")}
}

func (c *counter) load() (uint64, error) {
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var f counterFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("soft: corrupt counter file %s: %w", c.path, err)
	}
	return f.Value, nil
}

func (c *counter) Read() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load()
}

func (c *counter) Increment() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.load()
	if err != nil {
		return 0, err
	}
	if v == ^uint64(0) {
		return 0, errors.New("soft: counter exhausted")
	}
	b, err := json.Marshal(counterFile{Value: v + 1})
	if err != nil {
		return 0, err
	}
	if err := writeAtomic(c.path, b); err != nil {
		return 0, err
	}
	return v + 1, nil
}

func (c *counter) Strength() hw.Strength { return hw.StrengthSoftware }

// ReadLegacy returns the Plan 1 per-vault counter for vaultID from
// counter.json (0 if the file or the entry does not exist).
func (c *counter) ReadLegacy(vaultID []byte) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := map[string]uint64{}
	b, err := os.ReadFile(c.legacy)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return 0, fmt.Errorf("soft: corrupt Plan 1 counter file %s: %w", c.legacy, err)
	}
	return m[hex.EncodeToString(vaultID)], nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".counter-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := store.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
