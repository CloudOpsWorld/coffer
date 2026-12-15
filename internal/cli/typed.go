package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// typedFlags are the field flags of add and edit (spec §9).
type typedFlags struct {
	fields, files, levels, customs multi
	sets, rmFields, renames        multi // edit only
}

func (t *typedFlags) register(fs *flag.FlagSet, edit bool) {
	fieldHelp := "set a plain field: `f=value` (repeatable; a name that is no field of the type adds a plain text field)"
	if edit {
		fieldHelp += "; an empty value removes the field"
	}
	fs.Var(&t.fields, "field", fieldHelp)
	fs.Var(&t.files, "file", "set a field from a file: `f=PATH` (repeatable; a new name adds a secret file field)")
	fs.Var(&t.levels, "level", "set a field's protection: `f=plain|secret|locked` (repeatable)")
	fs.Var(&t.customs, "custom", "add a custom field: `f:kind[:level]` (repeatable; level secret if not given; kinds: "+kindList()+")")
	if edit {
		fs.Var(&t.sets, "set", "ask for a new value of field `f` (repeatable)")
		fs.Var(&t.rmFields, "rm-field", "remove field `f` (repeatable)")
		fs.Var(&t.renames, "rename-field", "rename a field: `old=new` (repeatable)")
	}
}

// kindList names every field kind, comma-separated.
func kindList() string {
	ks := vault.Kinds()
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

// any reports whether a field flag was given.
func (t *typedFlags) any() bool {
	return len(t.fields)+len(t.files)+len(t.levels)+len(t.customs)+len(t.sets)+len(t.rmFields)+len(t.renames) > 0
}

// errSecretFlag refuses a secret value on the command line.
func errSecretFlag(name string) error {
	return fmt.Errorf("field %q is not a plain field: its value is never taken from the command line; "+
		"use the prompt, --stdin or --set", clean(name))
}

// fieldLevel is one --level f=L.
type fieldLevel struct {
	name  string
	level vault.Level
}

func parseLevels(list []string) ([]fieldLevel, error) {
	var out []fieldLevel
	for _, s := range list {
		n, l, ok := strings.Cut(s, "=")
		if !ok || n == "" || !vault.Level(l).Valid() {
			return nil, usagef("--level wants f=plain|secret|locked, got %q", s)
		}
		out = append(out, fieldLevel{n, vault.Level(l)})
	}
	return out, nil
}

// parseCustom parses --custom f:kind[:level] (level secret if not given).
func parseCustom(s string) (agent.FieldSpec, error) {
	p := strings.Split(s, ":")
	if len(p) < 2 || len(p) > 3 {
		return agent.FieldSpec{}, usagef("--custom wants f:kind[:level], got %q", s)
	}
	if err := vault.ValidFieldName(p[0]); err != nil {
		return agent.FieldSpec{}, usagef("--custom %q: %v", s, err)
	}
	if !vault.FieldKind(p[1]).Valid() {
		return agent.FieldSpec{}, usagef("--custom %q: unknown kind %q", s, p[1])
	}
	level := vault.LevelSecret
	if len(p) == 3 {
		level = vault.Level(p[2])
		if !level.Valid() {
			return agent.FieldSpec{}, usagef("--custom %q: unknown level %q", s, p[2])
		}
	}
	return agent.FieldSpec{Name: p[0], Kind: p[1], Level: string(level)}, nil
}

func parseCustoms(list []string) ([]agent.FieldSpec, error) {
	var out []agent.FieldSpec
	for _, s := range list {
		c, err := parseCustom(s)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o agent.FieldSpec) bool { return o.Name == c.Name }) {
			return nil, usagef("--custom %q given twice", c.Name)
		}
		out = append(out, c)
	}
	return out, nil
}

// fileArg is one --file f=PATH.
type fileArg struct{ name, path string }

func parseFiles(list []string) ([]fileArg, error) {
	var out []fileArg
	for _, s := range list {
		n, p, ok := strings.Cut(s, "=")
		if !ok || n == "" || p == "" {
			return nil, usagef("--file wants f=PATH, got %q", s)
		}
		out = append(out, fileArg{n, p})
	}
	return out, nil
}

// readFileValue reads the file at path (at most vault.MaxFileValue bytes)
// into a buffer of its exact size (no growth leaves unwiped copies). The
// caller wipes it.
func readFileValue(path string) ([]byte, error) {
	// Refused before opening: opening a FIFO blocks until a writer comes.
	if st, err := os.Stat(path); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if st.Size() > vault.MaxFileValue {
		return nil, fmt.Errorf("%s: larger than %d bytes, the most a field holds", path, vault.MaxFileValue)
	}
	buf := make([]byte, st.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		secmem.Wipe(buf)
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var one [1]byte
	if n, _ := f.Read(one[:]); n != 0 { // grew while being read
		secmem.Wipe(buf)
		one[0] = 0
		return nil, fmt.Errorf("%s changed while being read", path)
	}
	return buf, nil
}

// templateField returns the template field name of item type typ (a v1
// name accepted).
func templateField(typ, name string) (vault.FieldTemplate, bool) {
	t, _ := vault.LegacyType(typ)
	ti, _ := vault.TypeOf(t)
	for _, f := range ti.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return vault.FieldTemplate{}, false
}

// templateSpec is the field spec of template field tf.
func templateSpec(tf vault.FieldTemplate) agent.FieldSpec {
	return agent.FieldSpec{Name: tf.Name, Kind: string(tf.Kind), Level: string(tf.Level)}
}

// promptValue asks for the value of field f of item: a plain one echoed
// (ReadLine), any other without echo (ReadSecret). A value of a
// multi-line kind is read whole (readValueLines). With optional, an empty
// answer skips the field (nil); else it is an error. The caller wipes the
// value.
func promptValue(e *Env, item string, f agent.FieldSpec, optional bool) ([]byte, error) {
	what := fmt.Sprintf("%s (%s, %s) of %s", f.Name, f.Kind, f.Level, clean(item))
	switch lineMode(vault.FieldKind(f.Kind)) {
	case modeArmor:
		what += ", paste it whole: read up to its -----END line"
	case modeDot:
		what += `, end it with a line holding only "."`
	}
	if optional {
		what += ", empty to skip"
	}
	v, err := readValueLines(e, what+": ", f.Name, vault.FieldKind(f.Kind), f.Level == string(vault.LevelPlain))
	if err != nil {
		return nil, err
	}
	if len(v) == 0 {
		if optional {
			return nil, nil
		}
		return nil, fmt.Errorf("empty value for %q (use --rm-field to remove a field)", clean(f.Name))
	}
	return v, nil
}

// How a value of a kind is ended at an interactive prompt.
const (
	modeOne   = iota // one line
	modeArmor        // a "-----BEGIN X-----" block: up to its "-----END X-----" line
	modeDot          // any lines: up to a line holding only "."
)

// lineMode is how a value of kind k is read at an interactive prompt.
func lineMode(k vault.FieldKind) int {
	switch k {
	case vault.KindPGPPrivateKey, vault.KindPGPPublicKey, vault.KindPEM, vault.KindSSHPrivateKey:
		return modeArmor
	case vault.KindMultiline:
		return modeDot
	}
	return modeOne
}

// readValueLines reads the value of field name (kind k) at an interactive
// prompt: echoed if plain, else without echo. A one-line prompt reads a
// single line; a multi-line paste into it would leave its other lines to
// the next prompts and the shell, so pending input after the line
// refuses the value (where the OS can tell; it is dropped either way). An
// armored kind whose first line is a BEGIN line is read up to the
// matching END line; input after it is dropped. A multiline value is read
// up to a line holding only "." (not part of the value). A secret value
// of several lines is read in one echo-off read (ReadSecretLines). An
// empty first line is an empty value (skip). The caller wipes the value.
func readValueLines(e *Env, prompt, name string, k vault.FieldKind, plain bool) ([]byte, error) {
	mode := lineMode(k)
	if mode == modeOne {
		var v []byte
		if plain {
			s, err := e.ReadLine(prompt)
			if err != nil {
				return nil, err
			}
			v = []byte(s)
		} else {
			var err error
			if v, err = e.ReadSecret(prompt); err != nil {
				return nil, err
			}
		}
		return v, discardAfter(e, v, name, true)
	}
	trim := func(l []byte) []byte { return bytes.TrimRight(l, " \t\r") }
	n, block := 0, false
	var end []byte // the line that ends the value
	next := func(line []byte) bool {
		n++
		t := trim(line)
		if n > 1 {
			return !bytes.Equal(t, end)
		}
		switch {
		case len(line) == 0:
		case mode == modeArmor && bytes.HasPrefix(t, []byte("-----BEGIN ")):
			end = append([]byte("-----END "), t[len("-----BEGIN "):]...)
		case mode == modeDot && string(t) != ".":
			end = []byte(".")
		default:
			return false
		}
		block = end != nil
		return block
	}
	var v []byte
	var err error
	switch {
	case plain:
		p := prompt
		v, err = collectLines(func() ([]byte, error) {
			s, err := e.ReadLine(p)
			p = ""
			return []byte(s), err
		}, next)
	case e.ReadSecretLines != nil:
		v, err = e.ReadSecretLines(prompt, next)
	default:
		p := prompt
		v, err = collectLines(func() ([]byte, error) {
			b, err := e.ReadSecret(p)
			p = ""
			return b, err
		}, next)
	}
	if err != nil {
		return nil, err
	}
	if mode == modeDot {
		// Drop the "." line (or a lone "." answer: an empty value).
		i := 0
		if block {
			i = bytes.LastIndexByte(v, '\n')
		}
		secmem.Wipe(v[i:])
		v = v[:i]
	}
	if !block {
		// One line: no block was started (empty, or not a BEGIN line).
		return v, discardAfter(e, v, name, len(v) > 0)
	}
	if len(v) > vault.MaxFieldValue {
		secmem.Wipe(v)
		e.discard()
		return nil, fmt.Errorf("the value of %q is longer than %d bytes, the most a field holds", clean(name), vault.MaxFieldValue)
	}
	if e.discard() {
		fmt.Fprintf(e.Stderr, "coffer: ignored the input after the value of %s\n", clean(name))
	}
	return v, nil
}

// discardAfter drops unread terminal input after a one-line answer v. With
// refuse, any such input (a multi-line paste into a one-line prompt)
// refuses the answer: v is wiped and an error returned.
func discardAfter(e *Env, v []byte, name string, refuse bool) error {
	if !e.discard() || !refuse {
		return nil
	}
	secmem.Wipe(v)
	return fmt.Errorf("more lines followed the value of %q: nothing was stored. It is a one-line field; "+
		"give a multi-line value with --file %s=PATH", clean(name), clean(name))
}

// discard runs e.DiscardInput if set.
func (e *Env) discard() bool { return e.DiscardInput != nil && e.DiscardInput() }

// appendLine returns v + "\n" + line. When v's buffer is too small it
// is copied to a larger one and wiped.
func appendLine(v, line []byte) []byte {
	if need := len(v) + 1 + len(line); need > cap(v) {
		out := make([]byte, len(v), max(2*cap(v), need, 256))
		copy(out, v)
		secmem.Wipe(v[:cap(v)])
		v = out
	}
	return append(append(v, '\n'), line...)
}

// wipeValues wipes every value of vs.
func wipeValues(vs map[string][]byte) {
	for _, v := range vs {
		secmem.Wipe(v)
	}
}

// specsItem is the item (no values) a put of specs would make, for
// vault.TouchesLock: the CLI predicts from metadata which lock password a
// change needs, so it asks for exactly that one before the request.
func specsItem(typ string, specs []agent.FieldSpec) vault.Item {
	t, _ := vault.LegacyType(typ)
	it := vault.Item{Type: t}
	for _, s := range specs {
		it.Fields = append(it.Fields, vault.Field{Name: s.Name, Kind: vault.FieldKind(s.Kind), Level: vault.Level(s.Level),
			FileName: s.FileName, From: s.From})
	}
	return it
}

// metaItem is m as a vault.Item without values (see specsItem).
func metaItem(m agent.ItemMeta) vault.Item {
	it := specsItem(m.Type, metaSpecs(m))
	if m.Locked {
		it.Lock = &vault.LockInfo{Version: m.LockVersion}
	}
	return it
}

// metaSpecs is m's field list as put specs (each keeps its value).
func metaSpecs(m agent.ItemMeta) []agent.FieldSpec {
	var out []agent.FieldSpec
	for _, f := range m.Fields {
		out = append(out, agent.FieldSpec{Name: f.Name, Kind: f.Kind, Level: f.Level, FileName: f.FileName})
	}
	return out
}

func hasLocked(specs []agent.FieldSpec) bool {
	return slices.ContainsFunc(specs, func(f agent.FieldSpec) bool { return f.Level == string(vault.LevelLocked) })
}

// errPutTooLarge says how to store what one request cannot carry.
var errPutTooLarge = errors.New("the values are too large for one request: " +
	"add large files one per edit (`coffer edit NAME --file F=PATH`)")

// checkPutSize refuses, before anything is asked or sent, values one put
// cannot carry.
func checkPutSize(values map[string][]byte) error {
	if err := agent.CheckPutValues(values); err != nil {
		if errors.Is(err, agent.ErrPutTooLarge) {
			return errPutTooLarge
		}
		return err
	}
	return nil
}

func cmdTypes(e *Env, args []string) error {
	if err := noArgs(e, "types", args); err != nil {
		return err
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	ts, err := c.Types()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	for _, t := range ts {
		switch {
		case t.Main != "":
			fmt.Fprintf(tw, "%s (main field: %s)\n", clean(t.Type), clean(t.Main))
		case len(t.Fields) == 0:
			fmt.Fprintf(tw, "%s (no template fields: add them with --custom)\n", clean(t.Type))
		default:
			fmt.Fprintln(tw, clean(t.Type))
		}
		for _, f := range t.Fields {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", clean(f.Name), clean(f.Kind), clean(f.Level))
		}
	}
	return tw.Flush()
}
