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
	field := fs.String("field", "", "print this field instead of the item's main field")
	reveal := fs.Bool("reveal", false, "allow printing a secret to a terminal")
	toClip := fs.Bool("copy", false, "copy the value to the clipboard instead (as coffer copy)")
	noClear := fs.Bool("no-clear", false, "with --copy: do not clear the clipboard after 30 s")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *reveal && *toClip || *noClear && !*toClip {
		return usagef("usage: coffer get <name> [--field f] [--reveal|--copy [--no-clear]]")
	}
	if *toClip {
		return copyField(e, pos[0], *field, *noClear)
	}
	tty := e.StdoutTTY()
	refuse := errors.New("refusing to print a secret to a terminal: pipe or redirect the output, use `coffer copy`, or add --reveal")
	if tty && *field == "" && !*reveal {
		return refuse
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	t, err := resolveTarget(c, pos[0], *field, mainFieldOf)
	if err != nil {
		return err
	}
	if t.known && t.f.Level == string(vault.LevelPlain) && t.f.Kind != string(vault.KindFile) {
		// Shown by list and show anyway: printed from the metadata, no
		// release (ruling P7).
		if tty {
			fmt.Fprintln(e.Stdout, clean(t.f.Value))
		} else {
			fmt.Fprint(e.Stdout, t.f.Value)
		}
		return nil
	}
	if tty && !*reveal && t.known {
		return refuse // before anything is released
	}
	lock, err := lockFor(e, t.meta, t.f, t.known)
	if err != nil {
		return err
	}
	v, info, err := c.RevealField(t.item, t.field, lock)
	secmem.Wipe(lock)
	if err != nil {
		return err
	}
	defer secmem.Wipe(v)
	if tty && !*reveal && info.Field.Level != string(vault.LevelPlain) {
		return refuse // the item appeared after the lookup: still never printed
	}
	if _, err := e.Stdout.Write(v); err != nil {
		return err
	}
	if tty {
		fmt.Fprintln(e.Stdout)
	}
	return nil
}

// target is what a release asks the agent for: the item (its id when the
// lookup found it) and the field. With known, meta and f are the item's
// and the field's descriptors.
type target struct {
	item, field string
	meta        agent.ItemMeta
	f           agent.FieldMeta
	known       bool
}

// resolveTarget looks nameOrID up without an audited request (status, then
// list: neither is recorded while the vault is unlocked), so a release can
// name the right field and ask for a lock password before it is sent. The
// field "" is main(item). When the vault is locked, the item does not exist
// or has no such field, the target is the request as given: the agent
// refuses it and records the refusal as the attempted action (reveal,
// copy, totp), never as a show.
func resolveTarget(c *agent.Client, nameOrID, field string, main func(agent.ItemMeta) string) (target, error) {
	t := target{item: nameOrID, field: field}
	m, ok, err := lookup(c, nameOrID)
	if err != nil || !ok {
		return t, err
	}
	t.item, t.meta = m.ID, m
	if t.field == "" {
		t.field = main(m)
	}
	t.f, t.known = m.Field(t.field)
	return t, nil
}

// lookup returns the metadata of the item nameOrID (an id first, then a
// name, as the vault resolves it); ok is false when the vault is locked or
// there is no such item.
func lookup(c *agent.Client, nameOrID string) (agent.ItemMeta, bool, error) {
	st, err := c.Status()
	if err != nil || !st.Unlocked {
		return agent.ItemMeta{}, false, err
	}
	items, err := c.List(agent.ListFilter{})
	if errors.Is(err, agent.ErrLocked) {
		return agent.ItemMeta{}, false, nil // locked since: the release is refused and recorded
	}
	if err != nil {
		return agent.ItemMeta{}, false, err
	}
	for _, by := range []func(agent.ItemMeta) string{
		func(m agent.ItemMeta) string { return m.ID },
		func(m agent.ItemMeta) string { return m.Name },
	} {
		for _, m := range items {
			if by(m) == nameOrID {
				return m, true, nil
			}
		}
	}
	return agent.ItemMeta{}, false, nil
}

// mainFieldOf is the field `get NAME`, `copy NAME` and `run` release: the
// type's Main field. A custom item has none in the catalogue: its field
// "secret" (where items stored their secret before typed fields, and where
// `edit --type custom` keeps the old main value) if it has one, else ""
// (the agent refuses: "item has no main field").
func mainFieldOf(m agent.ItemMeta) string {
	if m.Type != string(vault.TypeCustom) {
		main, _ := mainField(m.Type)
		return main
	}
	if _, ok := m.Field(customMain); ok {
		return customMain
	}
	return ""
}

// firstTOTPField is the field `totp NAME` uses: the item's first totp
// field ("" if none: the agent then refuses).
func firstTOTPField(m agent.ItemMeta) string {
	for _, f := range m.Fields {
		if f.Kind == string(vault.KindTOTP) {
			return f.Name
		}
	}
	return ""
}

func cmdTOTP(e *Env, args []string) error {
	fs := flags(e, "totp")
	field := fs.String("field", "", "the totp field (default: the item's first one)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer totp <name> [--field f]")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	t, err := resolveTarget(c, pos[0], *field, firstTOTPField)
	if err != nil {
		return err
	}
	lock, err := lockFor(e, t.meta, t.f, t.known)
	if err != nil {
		return err
	}
	code, info, err := c.TOTP(t.item, t.field, lock)
	secmem.Wipe(lock)
	if err != nil {
		return err
	}
	defer secmem.Wipe(code)
	if _, err := e.Stdout.Write(code); err != nil {
		return err
	}
	if e.StdoutTTY() {
		fmt.Fprintf(e.Stdout, " (%d s left)\n", info.SecondsLeft)
	}
	return nil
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
	field := fs.String("field", "", "copy this field instead of the item's main field")
	noClear := fs.Bool("no-clear", false, "do not clear the clipboard after 30 s")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer copy <name> [--field f] [--no-clear]")
	}
	return copyField(e, pos[0], *field, *noClear)
}

// copyField releases field (""= the main field) of item nameOrID through
// copy-field (prompted and audited as a copy) and puts it on the clipboard.
func copyField(e *Env, nameOrID, field string, noClear bool) error {
	if a, ok := e.Clipboard.(interface{ Available() error }); ok {
		if err := a.Available(); err != nil {
			return err // before releasing anything
		}
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	t, err := resolveTarget(c, nameOrID, field, mainFieldOf)
	if err != nil {
		return err
	}
	lock, err := lockFor(e, t.meta, t.f, t.known)
	if err != nil {
		return err
	}
	v, _, err := c.CopyField(t.item, t.field, lock)
	secmem.Wipe(lock)
	if err != nil {
		return err
	}
	if err := copyToClipboard(e, v, noClear); err != nil {
		var xe exitError
		if errors.As(err, &xe) {
			return err
		}
		return fmt.Errorf("item %q: %w", clean(nameOrID), err)
	}
	return nil
}

// copyToClipboard puts secret on the clipboard (and wipes it) and, unless
// noClear, clears it after e.ClearAfter, or at once on an interrupt.
func copyToClipboard(e *Env, secret []byte, noClear bool) error {
	// Signals are caught before the secret is placed, so an interrupt at
	// any point after it clears the clipboard (C-06).
	if bytes.IndexByte(secret, 0) >= 0 || !utf8.Valid(secret) {
		// The clipboard carries text: a NUL would cut it, invalid UTF-8
		// would be altered (audit C-14).
		secmem.Wipe(secret)
		return errors.New("its value was released (and audited) but NOT copied: it contains a NUL or is " +
			"not valid UTF-8 text, which the clipboard cannot carry unchanged; use `coffer get` or `coffer run`")
	}
	sig, stopSignals := copySignals()
	defer stopSignals()
	tok, err := e.Clipboard.Write(secret)
	secmem.Wipe(secret)
	if err != nil {
		return err
	}
	if noClear {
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

// runMain releases the main field of item for run through reveal-field
// (prompted and audited as a reveal). A locked one is refused: run cannot
// ask for a lock password yet. The caller wipes the value.
func runMain(c *agent.Client, item string) ([]byte, error) {
	t, err := resolveTarget(c, item, "", mainFieldOf)
	if err != nil {
		return nil, err
	}
	if t.known && t.f.Level == string(vault.LevelLocked) {
		return nil, fmt.Errorf("field %q of item %q is locked with an item lock; coffer run cannot use it yet",
			clean(t.field), clean(t.meta.Name))
	}
	v, _, err := c.RevealField(t.item, t.field, nil)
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
			val, err = runMain(c, sp.item)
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
