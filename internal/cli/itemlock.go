package cli

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// MinLockPasswordLen is the minimum length of an item lock password, in
// characters (spec §6: as for the vault passphrase).
const MinLockPasswordLen = MinPassphraseLen

// noEscrowPrompt asks for the confirmation every new lock password needs:
// there is no other copy of the key (spec §6).
const noEscrowPrompt = "A forgotten lock password means these fields are lost for good. Type I understand to continue: "

// readNewLockPassword asks twice for a new item lock password of item (at
// least MinLockPasswordLen characters), then for the typed confirmation
// "I understand". The caller wipes it.
func readNewLockPassword(e *Env, item string) ([]byte, error) {
	fmt.Fprintln(e.Stderr, "Use a password different from the vault passphrase.")
	p1, err := e.ReadSecret(fmt.Sprintf("New lock password for %s: ", clean(item)))
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, errors.New("empty lock password")
	}
	if n := utf8.RuneCount(p1); n < MinLockPasswordLen {
		secmem.Wipe(p1)
		return nil, fmt.Errorf("the lock password is too short (%d characters): use at least %d", n, MinLockPasswordLen)
	}
	p2, err := e.ReadSecret(fmt.Sprintf("Repeat lock password for %s: ", clean(item)))
	if err != nil {
		secmem.Wipe(p1)
		return nil, err
	}
	same := subtle.ConstantTimeCompare(p1, p2) == 1
	secmem.Wipe(p2)
	if !same {
		secmem.Wipe(p1)
		return nil, errors.New("the lock passwords do not match")
	}
	ok, err := e.ReadLine(noEscrowPrompt)
	if err != nil || ok != "I understand" {
		secmem.Wipe(p1)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("not confirmed: nothing was changed")
	}
	return p1, nil
}

// readLockPassword asks for the current lock password of item. The caller
// wipes it right after the one request it is for.
func readLockPassword(e *Env, item string) ([]byte, error) {
	p, err := e.ReadSecret(fmt.Sprintf("Lock password for %s: ", clean(item)))
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New("empty lock password")
	}
	return p, nil
}

func cmdItemLock(e *Env, args []string) error {
	fs := flags(e, "item-lock")
	fieldList := fs.String("fields", "", "lock these fields (`f,g`; default: every secret field)")
	change := fs.Bool("change", false, "change the item's lock password (asks the current one)")
	remove := fs.Bool("remove", false, "remove the item's lock (asks its password); the fields become secret")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *change && *remove || (*change || *remove) && *fieldList != "" {
		return usagef("usage: coffer item-lock <name> [--fields f,g] | --change | --remove")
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
	switch {
	case *change, *remove:
		if !m.Locked {
			return fmt.Errorf("item %q has no lock", clean(m.Name))
		}
		old, err := readLockPassword(e, m.Name)
		if err != nil {
			return err
		}
		defer secmem.Wipe(old)
		if *remove {
			if err := c.ItemLockRemove(m.ID, old); err != nil {
				return err
			}
			fmt.Fprintf(e.Stderr, "removed the lock of %s; its locked fields are secret\n", clean(m.Name))
			return nil
		}
		nw, err := readNewLockPassword(e, m.Name)
		if err != nil {
			return err
		}
		defer secmem.Wipe(nw)
		if err := c.ItemLockChange(m.ID, old, nw); err != nil {
			return err
		}
		fmt.Fprintf(e.Stderr, "changed the lock password of %s\n", clean(m.Name))
		return nil
	}
	if m.Locked {
		return fmt.Errorf("item %q already has a lock: use --change, or `coffer edit %s --level f=locked` to lock "+
			"more fields", clean(m.Name), clean(m.Name))
	}
	var fields []string
	if *fieldList != "" {
		for _, n := range strings.Split(*fieldList, ",") {
			if n = strings.TrimSpace(n); n == "" {
				return usagef("--fields has an empty field name: %q", *fieldList)
			}
			fields = append(fields, n)
		}
	} else {
		for _, f := range m.Fields {
			if f.Level == string(vault.LevelSecret) {
				fields = append(fields, f.Name)
			}
		}
		if len(fields) == 0 {
			return fmt.Errorf("item %q has no secret field to lock; name the fields with --fields", clean(m.Name))
		}
	}
	nw, err := readNewLockPassword(e, m.Name)
	if err != nil {
		return err
	}
	defer secmem.Wipe(nw)
	if err := c.ItemLockSet(m.ID, fields, nw); err != nil {
		return err
	}
	fmt.Fprintf(e.Stderr, "locked %s of %s\n", clean(strings.Join(fields, ", ")), clean(m.Name))
	return nil
}

// lockFor asks for the lock password field f of item m needs, if any: the
// current one for a locked field (nil otherwise). The caller wipes it.
func lockFor(e *Env, m agent.ItemMeta, f agent.FieldMeta, known bool) ([]byte, error) {
	if !known || f.Level != string(vault.LevelLocked) {
		return nil, nil
	}
	return readLockPassword(e, m.Name)
}
