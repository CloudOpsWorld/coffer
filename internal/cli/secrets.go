package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

func cmdGet(e *Env, args []string) error {
	fs := flags(e, "get")
	field := fs.String("field", "", "print this non-secret metadata field instead of the secret")
	reveal := fs.Bool("reveal", false, "allow printing the secret to a terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer get <name> [--field f] [--reveal]")
	}
	tty := e.StdoutTTY()
	if tty && *field == "" && !*reveal {
		return errors.New("refusing to print a secret to a terminal: pipe or redirect the output, use `coffer copy`, or add --reveal")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if *field != "" {
		m, err := c.Show(pos[0])
		if err != nil {
			return err
		}
		f, ok := m.Field(*field)
		if !ok || f.Level != string(vault.LevelPlain) || f.Kind == string(vault.KindFile) {
			return fmt.Errorf("item has no field %q", *field)
		}
		v := f.Value
		if tty {
			fmt.Fprintln(e.Stdout, clean(v))
		} else {
			fmt.Fprint(e.Stdout, v)
		}
		return nil
	}
	secret, err := getMain(c, pos[0])
	if err != nil {
		return err
	}
	defer secmem.Wipe(secret)
	if _, err := e.Stdout.Write(secret); err != nil {
		return err
	}
	if tty {
		fmt.Fprintln(e.Stdout)
	}
	return nil
}

// getMain returns the value of an item's Main field (the caller wipes it)
// through Get, so the agent records a refusal as the attempted reveal.
// Custom items have no Main field in the catalogue: the agent answers
// "item has no main field", and then their Main field is "secret"
// (mainField), where put stored a custom item's secret before typed fields
// and where edit --type custom moves it.
func getMain(c *agent.Client, nameOrID string) ([]byte, error) {
	v, err := c.Get(nameOrID)
	if err == nil || !errors.Is(err, agent.ErrNotFound) || !strings.HasSuffix(err.Error(), ": item has no main field") {
		return v, err
	}
	main, _ := mainField(string(vault.TypeCustom))
	v, _, err = c.RevealField(nameOrID, main, nil)
	return v, err
}

// Clipboard is the system clipboard.
type Clipboard interface {
	// Write puts secret on the clipboard and returns a token identifying
	// this content (it must not be or contain the secret).
	Write(secret []byte) (token any, err error)
	// Holds reports whether the clipboard still holds the content Write put
	// there (false if anything else was copied since, or on doubt).
	Holds(token any) bool
	// Clear empties the clipboard.
	Clear() error
}

// copySignals returns the signals that end `coffer copy` early (and clear
// the clipboard) and a function that stops their delivery. A variable for
// tests.
var copySignals = func() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	return ch, func() { signal.Stop(ch) }
}

func cmdCopy(e *Env, args []string) error {
	fs := flags(e, "copy")
	noClear := fs.Bool("no-clear", false, "do not clear the clipboard after 30 s")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer copy <name> [--no-clear]")
	}
	if a, ok := e.Clipboard.(interface{ Available() error }); ok {
		if err := a.Available(); err != nil {
			return err // before revealing anything
		}
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	secret, err := getMain(c, pos[0])
	if err != nil {
		return err
	}
	// Signals are caught before the secret is placed, so an interrupt at
	// any point after it clears the clipboard (C-06).
	if bytes.IndexByte(secret, 0) >= 0 || !utf8.Valid(secret) {
		// The clipboard carries text: a NUL would cut it, invalid UTF-8
		// would be altered (audit C-14).
		secmem.Wipe(secret)
		return fmt.Errorf("item %q: its secret was revealed (and audited) but NOT copied: it contains a NUL or is "+
			"not valid UTF-8 text, which the clipboard cannot carry unchanged; use `coffer get` or `coffer run`",
			clean(pos[0]))
	}
	sig, stopSignals := copySignals()
	defer stopSignals()
	tok, err := e.Clipboard.Write(secret)
	secmem.Wipe(secret)
	if err != nil {
		return err
	}
	if *noClear {
		fmt.Fprintln(e.Stderr, "copied to the clipboard (it will NOT be cleared automatically)")
		return nil
	}
	fmt.Fprintf(e.Stderr, "copied to the clipboard; clearing in %s (keep this running; Ctrl-C clears it now)\n", e.ClearAfter)
	timer := time.NewTimer(e.ClearAfter)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-sig:
		// Ctrl-C, the terminal closing (SIGHUP; on Windows CTRL_CLOSE_EVENT
		// arrives as SIGTERM and leaves a few seconds) or SIGTERM.
		if e.Clipboard.Holds(tok) {
			if err := e.Clipboard.Clear(); err != nil {
				return fmt.Errorf("interrupted; clearing the clipboard failed: %w", err)
			}
			fmt.Fprintln(e.Stderr, "interrupted: clipboard cleared")
		} else {
			fmt.Fprintln(e.Stderr, "interrupted: clipboard changed since; left alone")
		}
		return exitError{130}
	}
	if !e.Clipboard.Holds(tok) {
		fmt.Fprintln(e.Stderr, "clipboard changed since; left alone")
		return nil
	}
	if err := e.Clipboard.Clear(); err != nil {
		return fmt.Errorf("clear clipboard: %w", err)
	}
	fmt.Fprintln(e.Stderr, "clipboard cleared")
	return nil
}

// envSpec is one `--env NAME=item[:field]`: ref is everything after '=';
// item and field its split at the last ':' (field "" if none).
type envSpec struct{ name, ref, item, field string }

func parseEnvSpec(s string) (envSpec, error) {
	name, ref, ok := strings.Cut(s, "=")
	if !ok || name == "" || ref == "" {
		return envSpec{}, usagef("--env wants NAME=item[:field], got %q", s)
	}
	sp := envSpec{name: name, ref: ref, item: ref}
	if i := strings.LastIndexByte(ref, ':'); i > 0 && i < len(ref)-1 {
		sp.item, sp.field = ref[:i], ref[i+1:]
	}
	return sp, nil
}

// resolveEnvSpec decides between the two readings of a reference with a
// ':' (audit C-11): item names may contain ':', so "a:b" is the item "a:b"
// or field b of item a. The one that exists is used; if both do, it
// refuses rather than guess.
func resolveEnvSpec(c *agent.Client, sp envSpec) (envSpec, error) {
	_, wErr := c.Show(sp.ref)
	if wErr != nil && !errors.Is(wErr, agent.ErrNotFound) {
		return sp, wErr
	}
	m, sErr := c.Show(sp.item)
	if sErr != nil && !errors.Is(sErr, agent.ErrNotFound) {
		return sp, sErr
	}
	_, hasField := m.Field(sp.field)
	split := sErr == nil && hasField
	switch {
	case wErr == nil && split:
		return sp, fmt.Errorf("%q is ambiguous: there is an item named %q and a field %q of item %q; rename one",
			clean(sp.ref), clean(sp.ref), clean(sp.field), clean(sp.item))
	case wErr == nil:
		return envSpec{name: sp.name, ref: sp.ref, item: sp.ref}, nil
	case split:
		return sp, nil
	case sErr == nil:
		// The item exists without that field: the agent refuses the field
		// (not found: item has no field "x"), which runCommand reports.
		return sp, nil
	}
	return sp, sErr
}

// envField returns the value of field sp.field of item sp.item for run: a
// plain non-file field from show, any other through reveal-field (a secret
// field prompted and audited; a field the item does not have is the
// agent's refusal, never an empty value). The caller wipes it.
func envField(c *agent.Client, sp envSpec) ([]byte, error) {
	m, err := c.Show(sp.item)
	if err != nil {
		return nil, err
	}
	f, ok := m.Field(sp.field)
	switch {
	case ok && f.Level == string(vault.LevelPlain) && f.Kind != string(vault.KindFile):
		return []byte(f.Value), nil
	case ok && f.Level == string(vault.LevelLocked):
		return nil, fmt.Errorf("field %q of item %q is locked with an item lock; coffer run cannot use it yet",
			clean(sp.field), clean(sp.item))
	}
	v, _, err := c.RevealField(m.ID, sp.field, nil)
	return v, err
}

// cmdRun runs a command with secrets in its environment only. The values
// are built in buffers that are wiped once the child has started; the child
// exit code is propagated, and coffer's own failures exit 125, 126 or 127
// (see ExitRunFailed).
func cmdRun(e *Env, args []string) error {
	err := runCommand(e, args)
	var xe exitError
	if err == nil || errors.Is(err, flag.ErrHelp) || errors.As(err, &xe) {
		return err
	}
	return runFailure{err}
}

func runCommand(e *Env, args []string) error {
	fs := flags(e, "run")
	var envs multi
	fs.Var(&envs, "env", "`NAME=item[:field]`: set NAME to the item's secret (or metadata field; an item whose name contains the ':' is used as such, and if both exist run refuses); repeatable")
	if err := fs.Parse(args); err != nil { // stops at the command: its flags are its own
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	argv := fs.Args()
	if len(argv) == 0 || len(envs) == 0 {
		return usagef("usage: coffer run --env NAME=item[:field]... -- cmd [args]")
	}
	specs := make([]envSpec, 0, len(envs))
	for _, s := range envs {
		sp, err := parseEnvSpec(s)
		if err != nil {
			return err
		}
		specs = append(specs, sp)
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	var bufs [][]byte
	defer func() {
		for _, b := range bufs {
			secmem.Wipe(b)
		}
	}()
	envv := os.Environ()
	for _, sp := range specs {
		var val []byte
		if sp.field != "" {
			sp, err = resolveEnvSpec(c, sp)
			if err != nil {
				c.Close()
				return err
			}
		}
		if sp.field != "" {
			val, err = envField(c, sp)
		} else {
			val, err = getMain(c, sp.item)
		}
		if err != nil {
			c.Close()
			return err
		}
		b := make([]byte, 0, len(sp.name)+1+len(val))
		b = append(append(append(b, sp.name...), '='), val...)
		secmem.Wipe(val)
		bufs = append(bufs, b)
		envv = append(envv, aliasString(b)) // aliases b: wiped below
	}
	c.Close()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = envv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.Stdin, e.Stdout, e.Stderr
	// Ctrl-C goes to the child (same process group); we wait for it.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	err = cmd.Start()
	for _, b := range bufs {
		secmem.Wipe(b) // the child has its own copy now
	}
	cmd.Env = nil
	if err != nil {
		code := ExitRunCannotExec
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			code = ExitRunNotFound
		}
		fmt.Fprintf(e.Stderr, "coffer run: %s\n", clean(err.Error()))
		return exitError{code}
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code := ee.ExitCode()
		if code < 0 {
			code = ExitError // killed by a signal
		}
		return exitError{code}
	}
	return err
}
