package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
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

func cmdAdd(e *Env, args []string) error {
	var f itemFlags
	fs := f.register(e, "add", true)
	typ := fs.String("type", "", "item type: password, token or note (for SSH keys use gen-ssh-key / import-ssh-key)")
	fromStdin := fs.Bool("stdin", false, "read the secret from stdin instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer add <name> --type T [--field k=v]... [--tag t]... [--stdin]")
	}
	// The v1 type names; the agent stores them as login, api-token and
	// secure-note (vault.LegacyType).
	switch *typ {
	case "password", "token", "note":
	case string(vault.TypeSSHKey):
		return usagef("for SSH keys use `coffer gen-ssh-key` or `coffer import-ssh-key`")
	case "":
		return usagef("--type is required (password, token or note)")
	default:
		return usagef("unknown --type %q (password, token or note)", *typ)
	}
	pol, grace, err := policyArgs(f.grace, *typ)
	if err != nil {
		return err
	}
	fields, err := keyValues(f.fields)
	if err != nil {
		return err
	}
	secret, err := readItemSecret(e, *fromStdin, pos[0])
	if err != nil {
		return err
	}
	defer secmem.Wipe(secret)
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	main, kind := mainField(*typ)
	specs := []agent.FieldSpec{{Name: main, Kind: string(kind), Level: string(vault.LevelSecret)}}
	values := map[string][]byte{main: secret}
	for _, k := range sortedKeys(fields) {
		if k == main {
			return notPlainField(k)
		}
		if v := fields[k]; v != "" {
			specs = append(specs, agent.FieldSpec{Name: k, Kind: plainKind(v), Level: string(vault.LevelPlain)})
			values[k] = []byte(v)
		}
	}
	m, err := c.Put(agent.PutArgs{Name: pos[0], Type: *typ, Tags: f.tags, Fields: specs, Policy: pol, GraceMinutes: grace},
		values, nil, nil)
	if err != nil {
		return putErr(err)
	}
	fmt.Fprintf(e.Stderr, "added %s (%s)\n", clean(m.Name), m.Type)
	return nil
}

// mainField returns the Main field of item type typ (a v1 name accepted)
// and its template kind: what `add` and `edit --secret` set and `get`
// prints. Custom items have none: they use a secret text field "secret".
func mainField(typ string) (string, vault.FieldKind) {
	t, _ := vault.LegacyType(typ)
	ti, _ := vault.TypeOf(t)
	for _, f := range ti.Fields {
		if f.Name == ti.Main {
			return f.Name, f.Kind
		}
	}
	return "secret", vault.KindText
}

// plainKind is the kind of a new --field: text, or multiline if the value
// has a newline.
func plainKind(v string) string {
	if strings.Contains(v, "\n") {
		return string(vault.KindMultiline)
	}
	return string(vault.KindText)
}

func notPlainField(name string) error {
	return fmt.Errorf("field %q is not a plain field of the item", clean(name))
}

// editFields applies edit's changes to cur's field list: a type change
// carries the old Main field's value to the new type's Main field, a new
// secret goes to the Main field (added, or raised from plain), and --field
// values set plain fields (new ones are text or multiline; an empty value
// deletes the field). changed reports whether the list differs from cur's
// (else the put keeps it: Fields nil).
func editFields(cur agent.ItemMeta, newType string, fields map[string]string, hasSecret bool) (specs []agent.FieldSpec, main string, changed bool, err error) {
	for _, f := range cur.Fields {
		specs = append(specs, agent.FieldSpec{Name: f.Name, Kind: f.Kind, Level: f.Level})
	}
	find := func(name string) int {
		return slices.IndexFunc(specs, func(f agent.FieldSpec) bool { return f.Name == name })
	}
	finType := cur.Type
	if t, ok := vault.LegacyType(newType); ok {
		finType = string(t)
	}
	main, kind := mainField(finType)
	if finType != cur.Type {
		oldMain, _ := mainField(cur.Type)
		if i := find(oldMain); i >= 0 {
			if j := find(main); j >= 0 && j != i {
				return nil, "", false, fmt.Errorf("the item already has a field %q", clean(main))
			}
			specs[i] = agent.FieldSpec{Name: main, Kind: string(kind), Level: specs[i].Level, From: oldMain}
			changed = true
		}
	}
	if hasSecret {
		switch i := find(main); {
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
		val, i := fields[f], find(f)
		if f == main || i >= 0 && specs[i].Level != string(vault.LevelPlain) {
			return nil, "", false, notPlainField(f)
		}
		switch {
		case val == "" && i >= 0:
			specs = slices.Delete(specs, i, i+1)
			changed = true
		case val == "":
		case i < 0:
			specs = append(specs, agent.FieldSpec{Name: f, Kind: plainKind(val), Level: string(vault.LevelPlain)})
			changed = true
		}
	}
	return specs, main, changed, nil
}

func putErr(err error) error {
	if errors.Is(err, agent.ErrExists) {
		return errors.New("an item with that name already exists")
	}
	return err
}

// readItemSecret reads a new item secret from stdin (--stdin) or the terminal.
func readItemSecret(e *Env, fromStdin bool, name string) ([]byte, error) {
	var s []byte
	var err error
	if fromStdin {
		s, err = readAllSecret(e.Stdin)
	} else {
		s, err = e.ReadSecret(fmt.Sprintf("Secret for %s: ", clean(name)))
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
	fs := f.register(e, "edit", true)
	newName := fs.String("name", "", "rename the item")
	typ := fs.String("type", "", "change the item type")
	clearTags := fs.Bool("clear-tags", false, "remove all tags")
	confirm := fs.Bool("confirm", false, "set the policy to confirm every use")
	newSecret := fs.Bool("secret", false, "replace the secret (asked on the terminal)")
	fromStdin := fs.Bool("stdin", false, "replace the secret with stdin")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer edit <name> [flags]")
	}
	if *confirm && f.grace != 0 {
		return usagef("--confirm and --grace are mutually exclusive")
	}
	if *newSecret && *fromStdin {
		return usagef("--secret and --stdin are mutually exclusive")
	}
	fields, err := keyValues(f.fields)
	if err != nil {
		return err
	}
	if *newName == "" && *typ == "" && len(f.tags) == 0 && !*clearTags && !*confirm && f.grace == 0 &&
		!*newSecret && !*fromStdin && len(fields) == 0 {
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
	finalType := cur.Type
	if *typ != "" {
		finalType = *typ
	}
	if f.grace != 0 {
		if p.Policy, p.GraceMinutes, err = policyArgs(f.grace, finalType); err != nil {
			return err
		}
	} else if *confirm {
		p.Policy = vault.PolicyConfirm
	}
	hasSecret := *newSecret || *fromStdin
	specs, main, changed, err := editFields(cur, *typ, fields, hasSecret)
	if err != nil {
		return err
	}
	if changed {
		p.Fields = specs
	}
	values := map[string][]byte{}
	for k, v := range fields {
		if v != "" {
			values[k] = []byte(v)
		}
	}
	if hasSecret {
		secret, err := readItemSecret(e, *fromStdin, cur.Name)
		if err != nil {
			return err
		}
		defer secmem.Wipe(secret)
		values[main] = secret
	}
	m, err := c.Put(p, values, nil, nil)
	if err != nil {
		return putErr(err)
	}
	fmt.Fprintf(e.Stderr, "updated %s\n", clean(m.Name))
	return nil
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
	fmt.Fprintln(tw, "NAME\tTYPE\tPOLICY\tTAGS")
	want := *typ
	if t, ok := vault.LegacyType(want); ok {
		want = string(t) // a v1 type name lists its v2 type
	}
	for _, m := range items {
		if (want != "" && m.Type != want) || (*tag != "" && !slices.Contains(m.Tags, *tag)) {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", clean(m.Name), clean(m.Type), clean(policyText(m)), clean(strings.Join(m.Tags, ",")))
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
	plain := map[string]string{}
	for _, f := range m.Fields {
		if f.Level == string(vault.LevelPlain) && f.Kind != string(vault.KindFile) {
			plain[f.Name] = f.Value
		}
	}
	for _, k := range sortedKeys(plain) {
		fmt.Fprintf(tw, "%s:\t%s\n", clean(k), clean(plain[k]))
	}
	for _, u := range m.Unavailable {
		fmt.Fprintf(tw, "unavailable:\t%s\n", clean(u))
	}
	fmt.Fprintf(tw, "version:\t%d\n", m.Version)
	fmt.Fprintf(tw, "created:\t%s\n", m.Created.Local().Format(time.RFC3339))
	fmt.Fprintf(tw, "updated:\t%s\n", m.Updated.Local().Format(time.RFC3339))
	return tw.Flush()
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
