package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

// itemFlags are the metadata flags shared by add, gen-ssh-key and import-ssh-key.
type itemFlags struct {
	fields, tags multi
	grace        int
}

func (f *itemFlags) register(e *Env, cmd string, withFields bool) *flag.FlagSet {
	fs := flags(e, cmd)
	if withFields {
		fs.Var(&f.fields, "field", "non-secret metadata `key=value` (repeatable), e.g. username=alice, url=https://host")
	}
	fs.Var(&f.tags, "tag", "tag (repeatable)")
	fs.IntVar(&f.grace, "grace", 0, "grace window in `minutes` (1-1440; ssh-key items only)")
	return fs
}

// policyArgs validates --grace for an item of type typ.
func policyArgs(grace int, typ string) (string, int, error) {
	if grace == 0 {
		return vault.PolicyConfirm, 0, nil
	}
	if typ != string(vault.TypeSSHKey) {
		return "", 0, usagef("--grace is only allowed on ssh-key items")
	}
	if grace < 1 || grace > 1440 {
		return "", 0, usagef("--grace must be 1..1440 minutes")
	}
	return vault.PolicyGrace, grace, nil
}

// Usage of add and edit (also in `coffer help`).
const (
	addArgs = "<name> --type T [--field f=v]... [--file f=PATH]... [--level f=plain|secret|locked]... " +
		"[--custom f:kind[:level]]... [--stdin] [--no-lock] [--tag t]... [--grace N]"
	editArgs = "<name> [--name N] [--type T] [--field f=v]... [--file f=PATH]... [--set f]... [--level f=L]... " +
		"[--custom f:kind[:level]]... [--rm-field f]... [--rename-field old=new]... [--tag t]... [--grace N|--confirm] " +
		"[--secret|--stdin]"
)

// customMain is the field a custom item's "main" value lives in (see
// mainFieldOf): where items stored their secret before typed fields.
const customMain = "secret"

// findSpec returns the index of the field called name in specs, or -1.
func findSpec(specs []agent.FieldSpec, name string) int {
	return slices.IndexFunc(specs, func(f agent.FieldSpec) bool { return f.Name == name })
}

func cmdAdd(e *Env, args []string) error {
	var f itemFlags
	var tf typedFlags
	fs := f.register(e, "add", false)
	tf.register(fs, false)
	typ := fs.String("type", "", "item type (see `coffer types`; the v1 names password, token and note are accepted)")
	fromStdin := fs.Bool("stdin", false, "read the main field's value from stdin; nothing is asked, other fields come only "+
		"from --field and --file")
	noLock := fs.Bool("no-lock", false, "store the type's locked fields as secret instead of asking for a lock password")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer add %s", addArgs)
	}
	name := pos[0]
	t, ok := vault.LegacyType(*typ)
	switch {
	case *typ == "":
		return usagef("--type is required (see `coffer types`)")
	case !ok:
		return usagef("unknown --type %q (see `coffer types`)", *typ)
	case t == vault.TypeSSHKey:
		return usagef("for SSH keys use `coffer gen-ssh-key` or `coffer import-ssh-key`")
	}
	pol, grace, err := policyArgs(f.grace, string(t))
	if err != nil {
		return err
	}
	levels, err := parseLevels(tf.levels)
	if err != nil {
		return err
	}
	customs, err := parseCustoms(tf.customs)
	if err != nil {
		return err
	}
	plainVals, err := keyValues(tf.fields)
	if err != nil {
		return err
	}
	files, err := parseFiles(tf.files)
	if err != nil {
		return err
	}

	// The field list: the template's fields, then --custom ones, then
	// new plain fields from --field (ruling P6), each with its level.
	ti, _ := vault.TypeOf(t)
	var specs []agent.FieldSpec
	for _, tmpl := range ti.Fields {
		specs = append(specs, templateSpec(tmpl))
	}
	explicitLock := false
	for _, c := range customs {
		if findSpec(specs, c.Name) >= 0 {
			return usagef("%q is a field of the %s type: change its protection with --level", c.Name, t)
		}
		specs = append(specs, c)
		explicitLock = explicitLock || c.Level == string(vault.LevelLocked)
	}
	for _, l := range levels {
		i := findSpec(specs, l.name)
		if i < 0 {
			return usagef("--level %s: the %s type has no field %q (add one with --custom)", l.name, t, l.name)
		}
		specs[i].Level = string(l.level)
		explicitLock = explicitLock || l.level == vault.LevelLocked
	}
	if explicitLock && *noLock {
		return usagef("--no-lock conflicts with a field made locked by --level or --custom")
	}
	values := map[string][]byte{}
	defer wipeValues(values)
	for _, k := range sortedKeys(plainVals) {
		v := plainVals[k]
		switch i := findSpec(specs, k); {
		case i < 0:
			specs = append(specs, agent.FieldSpec{Name: k, Kind: plainKind(v), Level: string(vault.LevelPlain)})
		case specs[i].Level != string(vault.LevelPlain):
			return errSecretFlag(k)
		}
		if v != "" {
			values[k] = []byte(v)
		}
	}
	for _, fa := range files {
		i := findSpec(specs, fa.name)
		if i < 0 {
			specs = append(specs, agent.FieldSpec{Name: fa.name, Kind: string(vault.KindFile), Level: string(vault.LevelSecret)})
			i = len(specs) - 1
		}
		if _, dup := values[fa.name]; dup {
			return usagef("field %q is given twice", fa.name)
		}
		v, err := readFileValue(fa.path)
		if err != nil {
			return err
		}
		values[fa.name] = v
		if specs[i].Kind == string(vault.KindFile) {
			specs[i].FileName = filepath.Base(fa.path)
		}
	}
	if *fromStdin {
		if ti.Main == "" {
			return usagef("a %s item has no main field to read from --stdin: give its fields with --custom (they are asked for)", t)
		}
		if _, dup := values[ti.Main]; dup {
			return usagef("field %q is given twice (--stdin sets it)", ti.Main)
		}
		v, err := readItemSecret(e, true, name, ti.Main, "")
		if err != nil {
			return err
		}
		values[ti.Main] = v
	} else {
		// Ask, in template order, for each field no flag gave (file
		// fields only come from --file).
		for _, s := range specs {
			_, given := values[s.Name]
			_, empty := plainVals[s.Name]
			if given || empty || s.Kind == string(vault.KindFile) {
				continue
			}
			v, err := promptValue(e, name, s, true)
			if err != nil {
				return err
			}
			if v != nil {
				values[s.Name] = v
			}
		}
	}

	// Only fields with a value are stored. With --no-lock, the template's
	// locked fields are stored secret (show notes it).
	var kept []agent.FieldSpec
	var lowered []string
	for _, s := range specs {
		if _, ok := values[s.Name]; !ok {
			continue
		}
		if s.Level == string(vault.LevelLocked) && *noLock {
			s.Level = string(vault.LevelSecret)
			lowered = append(lowered, s.Name)
		}
		kept = append(kept, s)
	}
	if len(kept) == 0 {
		return errors.New("no field has a value: nothing to add")
	}
	if err := checkPutSize(values); err != nil {
		return err
	}
	var newLock []byte
	if hasLocked(kept) {
		if newLock, err = readNewLockPassword(e, name); err != nil {
			return err
		}
		defer secmem.Wipe(newLock)
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	m, err := c.Put(agent.PutArgs{Name: name, Type: string(t), Tags: f.tags, Fields: kept, Policy: pol, GraceMinutes: grace},
		values, nil, newLock)
	if err != nil {
		return putErr(err)
	}
	fmt.Fprintf(e.Stderr, "added %s (%s)\n", clean(m.Name), m.Type)
	for _, n := range lowered {
		fmt.Fprintf(e.Stderr, "%s is stored secret, below its template level (locked)\n", clean(n))
	}
	return nil
}

// mainField returns the Main field of item type typ (a v1 name accepted)
// and its template kind: what `add --stdin` and `edit --secret` set.
// Custom items have none: they use a secret text field "secret".
func mainField(typ string) (string, vault.FieldKind) {
	t, _ := vault.LegacyType(typ)
	ti, _ := vault.TypeOf(t)
	for _, f := range ti.Fields {
		if f.Name == ti.Main {
			return f.Name, f.Kind
		}
	}
	return customMain, vault.KindText
}

// plainKind is the kind of a new --field: text, or multiline if the value
// has a newline.
func plainKind(v string) string {
	if strings.Contains(v, "\n") {
		return string(vault.KindMultiline)
	}
	return string(vault.KindText)
}

// editFields applies edit's changes to cur's field list: a type change
// carries the old Main field's value to the new type's Main field (to
// custom: as the field "secret", keeping its kind and level), a new
// secret goes to the Main field (added, or raised from plain), and --field
// values set plain fields (a new one takes its template kind, else text or
// multiline; an empty value deletes the field). changed reports whether
// the list differs from cur's (else the put keeps it: Fields nil).
func editFields(cur agent.ItemMeta, newType string, fields map[string]string, hasSecret bool) (specs []agent.FieldSpec, main string, changed bool, err error) {
	specs = metaSpecs(cur)
	finType := cur.Type
	if t, ok := vault.LegacyType(newType); ok {
		finType = string(t)
	}
	main, kind := mainField(finType)
	if finType != cur.Type {
		oldMain, _ := mainField(cur.Type)
		if i := findSpec(specs, oldMain); i >= 0 {
			if j := findSpec(specs, main); j >= 0 && j != i {
				return nil, "", false, fmt.Errorf("the item already has a field %q", clean(main))
			}
			k := string(kind)
			if finType == string(vault.TypeCustom) {
				k = specs[i].Kind // a custom field may be of any kind: the value is kept as it is
			}
			specs[i] = agent.FieldSpec{Name: main, Kind: k, Level: specs[i].Level, From: oldMain, FileName: specs[i].FileName}
			changed = true
		}
	}
	if hasSecret {
		switch i := findSpec(specs, main); {
		case i < 0:
			specs = append(specs, agent.FieldSpec{Name: main, Kind: string(kind), Level: string(vault.LevelSecret)})
			changed = true
		case specs[i].Level == string(vault.LevelPlain):
			// A plain field of that name (a v1 item without a secret
			// migrated it as a custom field): the secret never goes into a
			// plain field.
			specs[i].Level = string(vault.LevelSecret)
			changed = true
		}
	}
	for _, f := range sortedKeys(fields) {
		val, i := fields[f], findSpec(specs, f)
		tf, isTemplate := templateField(finType, f)
		if f == main || i >= 0 && specs[i].Level != string(vault.LevelPlain) ||
			i < 0 && isTemplate && tf.Level != vault.LevelPlain {
			return nil, "", false, errSecretFlag(f)
		}
		switch {
		case val == "" && i >= 0:
			specs = slices.Delete(specs, i, i+1)
			changed = true
		case val == "":
		case i < 0 && isTemplate:
			specs = append(specs, templateSpec(tf))
			changed = true
		case i < 0:
			specs = append(specs, agent.FieldSpec{Name: f, Kind: plainKind(val), Level: string(vault.LevelPlain)})
			changed = true
		}
	}
	return specs, main, changed, nil
}

func putErr(err error) error {
	switch {
	case errors.Is(err, agent.ErrExists):
		return errors.New("an item with that name already exists")
	case errors.Is(err, agent.ErrPutTooLarge):
		return errPutTooLarge
	}
	return err
}

// readItemSecret reads a new item secret from stdin (--stdin) or the terminal.
func readItemSecret(e *Env, fromStdin bool, name, field string, kind vault.FieldKind) ([]byte, error) {
	var s []byte
	var err error
	if fromStdin {
		s, err = readAllSecret(e.Stdin)
	} else {
		prompt := fmt.Sprintf("Secret for %s", clean(name))
		switch lineMode(kind) {
		case modeArmor:
			prompt += ", paste it whole: read up to its -----END line"
		case modeDot:
			prompt += `, end it with a line holding only "."`
		}
		s, err = readValueLines(e, prompt+": ", field, kind, false)
	}
	if err != nil {
		return nil, err
	}
	if len(s) == 0 {
		return nil, errors.New("empty secret")
	}
	return s, nil
}

func cmdEdit(e *Env, args []string) error {
	var f itemFlags
	var tf typedFlags
	fs := f.register(e, "edit", false)
	tf.register(fs, true)
	newName := fs.String("name", "", "rename the item")
	typ := fs.String("type", "", "change the item type (to custom: the main value is kept as the field \"secret\")")
	clearTags := fs.Bool("clear-tags", false, "remove all tags")
	confirm := fs.Bool("confirm", false, "set the policy to confirm every use")
	newSecret := fs.Bool("secret", false, "replace the main field's value (asked on the terminal)")
	fromStdin := fs.Bool("stdin", false, "replace the main field's value with stdin")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer edit %s", editArgs)
	}
	if *confirm && f.grace != 0 {
		return usagef("--confirm and --grace are mutually exclusive")
	}
	if *newSecret && *fromStdin {
		return usagef("--secret and --stdin are mutually exclusive")
	}
	levels, err := parseLevels(tf.levels)
	if err != nil {
		return err
	}
	customs, err := parseCustoms(tf.customs)
	if err != nil {
		return err
	}
	fields, err := keyValues(tf.fields)
	if err != nil {
		return err
	}
	files, err := parseFiles(tf.files)
	if err != nil {
		return err
	}
	renames, err := keyValuesOrdered("--rename-field", tf.renames)
	if err != nil {
		return err
	}
	if *newName == "" && *typ == "" && len(f.tags) == 0 && !*clearTags && !*confirm && f.grace == 0 &&
		!*newSecret && !*fromStdin && !tf.any() {
		return usagef("nothing to change")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	cur, err := c.Show(pos[0])
	if err != nil {
		return err
	}
	p := agent.PutArgs{ID: cur.ID, Name: *newName, Type: *typ}
	if len(f.tags) > 0 {
		p.Tags = f.tags
	} else if *clearTags {
		p.Tags = []string{}
	}
	finType := cur.Type
	if t, ok := vault.LegacyType(*typ); ok {
		finType = string(t)
	}
	if f.grace != 0 {
		if p.Policy, p.GraceMinutes, err = policyArgs(f.grace, finType); err != nil {
			return err
		}
	} else if *confirm {
		p.Policy = vault.PolicyConfirm
	}
	// --field values of --custom fields are those fields' values.
	customVals := map[string]string{}
	for _, cs := range customs {
		if v, ok := fields[cs.Name]; ok {
			if cs.Level != string(vault.LevelPlain) {
				return errSecretFlag(cs.Name)
			}
			customVals[cs.Name] = v
			delete(fields, cs.Name)
		}
	}
	hasSecret := *newSecret || *fromStdin
	specs, main, changed, err := editFields(cur, *typ, fields, hasSecret)
	if err != nil {
		return err
	}
	for _, cs := range customs {
		if findSpec(specs, cs.Name) >= 0 {
			return fmt.Errorf("the item already has a field %q", clean(cs.Name))
		}
		specs = append(specs, cs)
		changed = true
	}
	for _, r := range renames {
		i := findSpec(specs, r[0])
		switch {
		case i < 0:
			return fmt.Errorf("item has no field %q", clean(r[0]))
		case findSpec(specs, r[1]) >= 0:
			return fmt.Errorf("the item already has a field %q", clean(r[1]))
		}
		if specs[i].From == "" {
			specs[i].From = specs[i].Name
		}
		specs[i].Name = r[1]
		changed = true
	}
	for _, n := range tf.rmFields {
		i := findSpec(specs, n)
		if i < 0 {
			return fmt.Errorf("item has no field %q", clean(n))
		}
		specs = slices.Delete(specs, i, i+1)
		changed = true
	}
	for _, l := range levels {
		i := findSpec(specs, l.name)
		if i < 0 {
			return fmt.Errorf("item has no field %q", clean(l.name))
		}
		if specs[i].Level != string(l.level) {
			specs[i].Level = string(l.level)
			changed = true
		}
	}
	// Values from the command line go only into fields that are plain in
	// the FINAL list (after --custom, --rename-field and --level): a
	// --level raising a --field target would store an argv value as
	// secret or locked (spec §12).
	for _, vals := range []map[string]string{fields, customVals} {
		for _, k := range sortedKeys(vals) {
			if vals[k] == "" {
				continue // a deletion carries no value
			}
			switch i := findSpec(specs, k); {
			case i < 0:
				return fmt.Errorf("--field %s: the item has no field %q after this edit", clean(k), clean(k))
			case specs[i].Level != string(vault.LevelPlain):
				return errSecretFlag(k)
			}
		}
	}
	values := map[string][]byte{}
	defer wipeValues(values)
	for k, v := range fields {
		if v != "" {
			values[k] = []byte(v)
		}
	}
	for k, v := range customVals {
		if v != "" {
			values[k] = []byte(v)
		}
	}
	setValue := func(name string, v []byte) error {
		if _, dup := values[name]; dup {
			secmem.Wipe(v)
			return usagef("field %q is given twice", name)
		}
		values[name] = v
		return nil
	}
	// addTemplate adds the final type's template field name (absent from
	// the item) to the list; false if the type has no such field.
	addTemplate := func(name string) bool {
		tfl, ok := templateField(finType, name)
		if ok {
			specs = append(specs, templateSpec(tfl))
			changed = true
		}
		return ok
	}
	for _, fa := range files {
		i := findSpec(specs, fa.name)
		if i < 0 {
			if !addTemplate(fa.name) {
				specs = append(specs, agent.FieldSpec{Name: fa.name, Kind: string(vault.KindFile), Level: string(vault.LevelSecret)})
				changed = true
			}
			i = len(specs) - 1
		}
		v, err := readFileValue(fa.path)
		if err != nil {
			return err
		}
		if err := setValue(fa.name, v); err != nil {
			return err
		}
		if specs[i].Kind == string(vault.KindFile) {
			specs[i].FileName = filepath.Base(fa.path)
			changed = true
		}
	}
	// --set fields, and --custom fields no flag gave a value: asked for.
	sets := slices.Clone([]string(tf.sets))
	for _, cs := range customs {
		if _, given := customVals[cs.Name]; !given && !slices.Contains(sets, cs.Name) {
			if _, given := values[cs.Name]; !given {
				sets = append(sets, cs.Name)
			}
		}
	}
	for _, n := range sets {
		i := findSpec(specs, n)
		if i < 0 {
			if !addTemplate(n) {
				return fmt.Errorf("item has no field %q (add one with --custom %s:KIND)", clean(n), clean(n))
			}
			i = len(specs) - 1
		}
		if specs[i].Kind == string(vault.KindFile) {
			return usagef("field %q is a file field: set it with --file %s=PATH", n, n)
		}
		v, err := promptValue(e, cur.Name, specs[i], false)
		if err != nil {
			return err
		}
		if err := setValue(n, v); err != nil {
			return err
		}
	}
	if hasSecret {
		var kind vault.FieldKind
		if i := findSpec(specs, main); i >= 0 {
			kind = vault.FieldKind(specs[i].Kind)
		}
		secret, err := readItemSecret(e, *fromStdin, cur.Name, main, kind)
		if err != nil {
			return err
		}
		if err := setValue(main, secret); err != nil {
			return err
		}
	}
	if changed {
		p.Fields = specs
	}
	if err := checkPutSize(values); err != nil {
		return err
	}
	// The lock password the change needs, judged from metadata as the
	// agent judges it (vault.TouchesLock): the current one for a change
	// touching the item's lock, a new one when the item gets its first
	// locked field.
	var lockPass, newLock []byte
	switch {
	case cur.Locked && vault.TouchesLock(metaItem(cur), specsItem(finType, specs), values):
		if lockPass, err = readLockPassword(e, cur.Name); err != nil {
			return err
		}
		defer secmem.Wipe(lockPass)
	case !cur.Locked && hasLocked(specs):
		if newLock, err = readNewLockPassword(e, cur.Name); err != nil {
			return err
		}
		defer secmem.Wipe(newLock)
	}
	m, err := c.Put(p, values, lockPass, newLock)
	if err != nil {
		return putErr(err)
	}
	fmt.Fprintf(e.Stderr, "updated %s\n", clean(m.Name))
	return nil
}

// keyValuesOrdered parses old=new pairs of flag name, in order.
func keyValuesOrdered(name string, kvs []string) ([][2]string, error) {
	var out [][2]string
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || v == "" {
			return nil, usagef("%s wants old=new, got %q", name, kv)
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

func cmdRm(e *Env, args []string) error {
	fs := flags(e, "rm")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer rm <name>")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Delete(pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(e.Stderr, "deleted %s\n", clean(pos[0]))
	return nil
}

func policyText(m agent.ItemMeta) string {
	if m.Policy == vault.PolicyGrace {
		return fmt.Sprintf("grace %d min", m.GraceMinutes)
	}
	return m.Policy
}

func cmdLs(e *Env, args []string) error {
	fs := flags(e, "ls")
	typ := fs.String("type", "", "only items of this type")
	tag := fs.String("tag", "", "only items with this tag")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: coffer ls [--type T] [--tag t]")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	items, err := c.List(agent.ListFilter{})
	if err != nil {
		return err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTYPE\tPOLICY\tLOCK\tTAGS")
	want := *typ
	if t, ok := vault.LegacyType(want); ok {
		want = string(t) // a v1 type name lists its v2 type
	}
	for _, m := range items {
		if (want != "" && m.Type != want) || (*tag != "" && !slices.Contains(m.Tags, *tag)) {
			continue
		}
		lock := "-"
		if m.Locked {
			lock = "locked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(m.Name), clean(m.Type), clean(policyText(m)), lock,
			clean(strings.Join(m.Tags, ",")))
	}
	return tw.Flush()
}

func cmdShow(e *Env, args []string) error {
	fs := flags(e, "show")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer show <name>")
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	m, err := c.Show(pos[0])
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "name:\t%s\n", clean(m.Name))
	fmt.Fprintf(tw, "id:\t%s\n", clean(m.ID))
	fmt.Fprintf(tw, "type:\t%s\n", clean(m.Type))
	fmt.Fprintf(tw, "policy:\t%s\n", clean(policyText(m)))
	if len(m.Tags) > 0 {
		fmt.Fprintf(tw, "tags:\t%s\n", clean(strings.Join(m.Tags, ", ")))
	}
	if m.Locked {
		fmt.Fprintf(tw, "lock:\titem lock set (version %d)\n", m.LockVersion)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(m.Fields) > 0 {
		fmt.Fprintln(e.Stdout, "fields:")
	}
	for _, f := range m.Fields {
		fmt.Fprintf(e.Stdout, "  %s\n", fieldLine(m, f))
	}
	for _, u := range m.Unavailable {
		fmt.Fprintf(e.Stdout, "unavailable: %s\n", clean(u))
	}
	fmt.Fprintf(tw, "version:\t%d\n", m.Version)
	fmt.Fprintf(tw, "created:\t%s\n", m.Created.Local().Format(time.RFC3339))
	fmt.Fprintf(tw, "updated:\t%s\n", m.Updated.Local().Format(time.RFC3339))
	return tw.Flush()
}

// fieldLine is one field of show: "name (level): value", "(secret)" or
// "(locked)", a file's name and size, and a note when the field is below
// its template level.
func fieldLine(m agent.ItemMeta, f agent.FieldMeta) string {
	var val string
	switch {
	case f.Level == string(vault.LevelLocked):
		val = "(locked)"
	case f.Level != string(vault.LevelPlain):
		val = "(secret)"
	case f.Kind == string(vault.KindFile):
		val = fmt.Sprintf("(file %s, %d bytes)", clean(f.FileName), f.Size)
	default:
		val = clean(f.Value)
	}
	line := fmt.Sprintf("%s (%s): %s", clean(f.Name), clean(f.Level), val)
	if f.Level != string(vault.LevelPlain) && f.Kind == string(vault.KindFile) && f.FileName != "" {
		line += fmt.Sprintf(" (file %s, %d bytes)", clean(f.FileName), f.Size)
	}
	if f.BelowTemplate {
		if tf, ok := templateField(m.Type, f.Name); ok {
			line += fmt.Sprintf("  below its template level (%s)", tf.Level)
		}
	}
	return line
}

func cmdGenSSHKey(e *Env, args []string) error {
	var f itemFlags
	fs := f.register(e, "gen-ssh-key", false)
	kind := fs.String("kind", sshagent.KindEd25519, "key kind: ed25519, ecdsa-p256 or rsa-4096")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer gen-ssh-key <name> [--kind K] [--grace N] [--tag t]...")
	}
	pol, grace, err := policyArgs(f.grace, string(vault.TypeSSHKey))
	if err != nil {
		return err
	}
	priv, pub, err := sshagent.Generate(*kind)
	if errors.Is(err, sshagent.ErrUnsupportedKey) {
		return usagef("%v", err)
	}
	if err != nil {
		return err
	}
	defer secmem.Wipe(priv)
	return putSSHKey(e, pos[0], f.tags, pol, grace, priv, pub)
}

func cmdImportSSHKey(e *Env, args []string) error {
	var f itemFlags
	fs := f.register(e, "import-ssh-key", false)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usagef("usage: coffer import-ssh-key <name> <file> [--grace N] [--tag t]...")
	}
	pol, grace, err := policyArgs(f.grace, string(vault.TypeSSHKey))
	if err != nil {
		return err
	}
	pemBytes, err := os.ReadFile(pos[1])
	if err != nil {
		return err
	}
	defer secmem.Wipe(pemBytes)
	priv, pub, err := sshagent.Import(pemBytes, nil)
	if errors.Is(err, sshagent.ErrPassphraseRequired) {
		pp, rerr := e.ReadSecret("Passphrase of the key file: ")
		if rerr != nil {
			return rerr
		}
		priv, pub, err = sshagent.Import(pemBytes, pp)
		secmem.Wipe(pp)
	}
	if err != nil {
		return err
	}
	defer secmem.Wipe(priv)
	if err := putSSHKey(e, pos[0], f.tags, pol, grace, priv, pub); err != nil {
		return err
	}
	fmt.Fprintf(e.Stderr, "You may now delete the key file %s (the vault holds the key).\n", pos[1])
	return nil
}

// putSSHKey stores an SSH key item (public half in the plain field
// public-key, where the SSH agent looks for it) and prints the public key.
func putSSHKey(e *Env, name string, tags []string, pol string, grace int, priv []byte, pub string) error {
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Put(agent.PutArgs{Name: name, Type: string(vault.TypeSSHKey), Tags: tags, Policy: pol, GraceMinutes: grace,
		Fields: []agent.FieldSpec{
			{Name: vault.FieldPrivateKey, Kind: string(vault.KindSSHPrivateKey), Level: string(vault.LevelSecret)},
			{Name: vault.FieldPublicKey, Kind: string(vault.KindSSHPublicKey), Level: string(vault.LevelPlain)},
		}}, map[string][]byte{vault.FieldPrivateKey: priv, vault.FieldPublicKey: []byte(pub)}, nil, nil)
	if err != nil {
		return putErr(err)
	}
	fmt.Fprintln(e.Stdout, pub)
	return nil
}
