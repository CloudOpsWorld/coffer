package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// cmdInit creates the vault in-process (vault.Create holds store.Lock on the
// vault path). The recovery key is printed exactly once.
func cmdInit(e *Env, args []string) error {
	fs := flags(e, "init")
	allowWeak := fs.Bool("allow-weak", false, allowWeakHelp)
	keyOut := fs.String("recovery-key-out", "", "write the recovery key to this new `file` (mode 0600, outside the data directory) instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("no arguments expected")
	}
	if err := recoveryKeyDest(e, *keyOut); err != nil {
		return err // before anything is created
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(vp); err == nil {
		return fmt.Errorf("a vault already exists at %s", vp)
	}
	warnSyncFolder(e, vp)
	pass, err := readNewPassphrase(e, "vault passphrase")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	sel := e.Backends(dir)
	if sel.Hint != "" {
		fmt.Fprintln(e.Stderr, "hint: "+sel.Hint)
	}
	var v *vault.Vault
	var rk *recovery.Key
	err = enrollWith(e, &sel, *allowWeak, func(be hw.Backend) error {
		var err error
		v, rk, err = vault.Create(vp, pass, be, sel.Counter)
		return err
	})
	if err != nil {
		return err
	}
	defer v.Close()
	defer rk.Wipe()

	fmt.Fprintf(e.Stdout, "Vault created: %s\n\n", vp)
	display, err := showRecoveryKey(e.Stdout, rk, backup.Fingerprint(v.BackupSigningPublic()), *keyOut)
	defer secmem.Wipe(display)
	if err != nil {
		if derr := v.Discard(); derr != nil {
			return fmt.Errorf("%w; discarding the new vault also failed: %v. Delete %s by hand, then run `coffer init` again",
				err, derr, vp)
		}
		return fmt.Errorf("%w; the new vault was discarded: run `coffer init` again", err)
	}
	if v.Weak() {
		fmt.Fprintln(e.Stderr, "WARNING: no hardware key protects this vault: it is protected by the passphrase alone.")
	}
	if err := confirmLastGroup(e, display); err != nil {
		derr := v.Discard()
		if errors.Is(derr, vault.ErrNotFresh) {
			return fmt.Errorf("%w; the vault at %s was changed in the meantime and was NOT discarded: "+
				"it is in use, so keep it and run `coffer rotate-recovery` to get a recovery key you can save", err, vp)
		}
		if derr != nil {
			return fmt.Errorf("%w, and discarding the new vault failed: %v. Delete %s (and %s) by hand, "+
				"then run `coffer init` again", err, derr, vp, vp+".lock")
		}
		return fmt.Errorf("%w; the new vault and its device key were discarded: run `coffer init` again", err)
	}
	if err := auditInit(e, v, sel); err != nil {
		return fmt.Errorf("the vault was created, but its creation was NOT recorded in the audit log: %w", err)
	}
	fmt.Fprintln(e.Stdout, "Recovery key confirmed. Run `coffer unlock` to start using the vault.")
	return nil
}

// auditInit starts the new vault's audit log with a keyed enroll entry that
// records the device backend and its strength (spec: a passphrase-only
// vault is recorded as a weaker configuration). Written only after the
// recovery key is confirmed: until then the vault may still be discarded.
// A log left over from an earlier vault is moved aside.
func auditInit(e *Env, v *vault.Vault, sel hw.Selection) error {
	lp, err := store.LogPath()
	if err != nil {
		return err
	}
	aside, err := moveAsideLog(lp, "previous")
	if err != nil {
		return err
	}
	ev := audit.Event{Kind: audit.KindEnroll, Item: "vault created", Decision: "init", Method: selectionMethod(v, sel)}
	if aside != nil {
		ev.Key = aside.describe()
		fmt.Fprintf(e.Stdout, "An audit.log left over from an earlier vault was moved aside to %s.\n", aside.name)
	}
	return startLog(v, lp, ev)
}

// selectionMethod is an audit Method for a vault just written on this
// machine: its device protection, the rollback counter and every fallback
// of the hardware selection.
func selectionMethod(v *vault.Vault, sel hw.Selection) string {
	m := v.Protection() + "; rollback counter " + hw.DescribeCounter(sel.Counter)
	if len(sel.Notes) > 0 {
		m += "; fallbacks: " + strings.Join(sel.Notes, " | ")
	}
	return m
}

// allowWeakHelp is the help of --allow-weak (init, restore,
// enroll-request, enroll-complete).
const allowWeakHelp = "if this machine's hardware key cannot be created now, continue with passphrase-only " +
	"protection without asking (otherwise a terminal user is asked, and a script stops)"

// enrollWith runs op (which enrolls a device key) with the selected
// backend. If that backend cannot make a key (hw.ErrUnavailable: an
// unsigned macOS build's Secure Enclave, Windows Hello not set up, a
// transient TPM error) and the selection has a passphrase-only fallback,
// it uses the fallback only with consent (audit C-12): allowWeak
// (--allow-weak), or a yes on the terminal; without a terminal it stops.
// It then warns and runs op again with the fallback, which then is sel's
// backend, with a note saying so.
func enrollWith(e *Env, sel *hw.Selection, allowWeak bool, op func(hw.Backend) error) error {
	err := op(sel.Backend)
	if err == nil || sel.Fallback == nil || !errors.Is(err, hw.ErrUnavailable) {
		return err
	}
	if !allowWeak {
		why := fmt.Sprintf("%s could not create a key (%v)", sel.Backend.Name(), err)
		if !e.StdinTTY() {
			return fmt.Errorf("%s; refusing to fall back to passphrase-only protection without --allow-weak "+
				"(nothing was created)", why)
		}
		ans, rerr := e.ReadLine(fmt.Sprintf("%s. Continue with passphrase-only protection (weaker; `coffer device "+
			"upgrade` can add the hardware key later)? [y/N] ", why))
		if rerr != nil {
			return rerr
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return fmt.Errorf("%s; stopped (nothing was created)", why)
		}
	}
	note := fmt.Sprintf("device key: %s could not create a key (%v); using the passphrase-only fallback "+
		"(for a vault: run `coffer device upgrade` once that is fixed)", sel.Backend.Name(), err)
	fmt.Fprintln(e.Stderr, "WARNING: "+note)
	sel.Notes = append(sel.Notes, note)
	sel.Backend, sel.Fallback = sel.Fallback, nil
	return op(sel.Backend)
}

// showRecoveryKey prints the recovery key (the only time it is shown), or
// writes it to the new file keyOut, and the backup-signing fingerprint,
// returning the display form for confirmation (the caller wipes it, also
// on error).
func showRecoveryKey(w io.Writer, rk *recovery.Key, fingerprint, keyOut string) ([]byte, error) {
	display := []byte(rk.String())
	if keyOut != "" {
		if err := writeKeyFile(keyOut, display); err != nil {
			return display, err
		}
		fmt.Fprintf(w, "RECOVERY KEY written to %s (readable only by you). Write it down, keep it offline\n", keyOut)
		fmt.Fprintln(w, "and then delete that file; it is the only way to restore a backup or recover a lost device.")
		fmt.Fprintln(w)
	} else {
		fmt.Fprintln(w, "RECOVERY KEY - shown only this once. Write it down and keep it offline;")
		fmt.Fprintln(w, "it is the only way to restore a backup or recover a lost device:")
		writeKey(w, display)
	}
	fmt.Fprintf(w, "Backup-signing fingerprint: %s\n", fingerprint)
	fmt.Fprintln(w, "(`coffer backup verify` shows this fingerprint for backups signed by this vault.)")
	fmt.Fprintln(w)
	return display, nil
}

// recoveryKeyDest checks, before anything is created or rotated, that the
// recovery key will go somewhere safe (audit C-07): the new file keyOut
// (outside the data directory, not existing yet), or a terminal on stdout.
// A log, pipe or file on stdout would keep the only master key.
func recoveryKeyDest(e *Env, keyOut string) error {
	if keyOut != "" {
		abs, err := filepath.Abs(keyOut)
		if err != nil {
			return err
		}
		if err := outsideDataDir(abs, "the recovery key file"); err != nil {
			return err
		}
		if _, err := os.Lstat(abs); err == nil {
			return fmt.Errorf("%s already exists: --recovery-key-out wants a new file", keyOut)
		}
		return nil
	}
	if e.StdoutTTY() || e.RecoveryKeyToPipe {
		return nil
	}
	return errors.New("refusing to write the recovery key to standard output, which is not a terminal " +
		"(a log, pipe or file would keep the only master key): run this in a terminal, or use " +
		"--recovery-key-out FILE (a new file, readable only by you, outside the data directory)")
}

// writeKeyFile writes the displayed recovery key to the new file path,
// created exclusively (never an existing file or a planted link) and
// readable only by the user: mode 0600, and on Windows an owner-only,
// protected DACL rather than the folder's inherited one (V-CDE-02). The
// key and the newline are written separately, so no unwiped copy of the
// key is made.
func writeKeyFile(path string, display []byte) error {
	f, err := store.CreatePrivate(path)
	if err != nil {
		return fmt.Errorf("cannot create the recovery key file: %w", err)
	}
	_, err = f.Write(display)
	if err == nil {
		_, err = f.Write([]byte{'\n'})
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("cannot write the recovery key file: %w", err)
	}
	return nil
}

// writeKey prints a displayed recovery key on its own indented line. The
// bytes go straight to w, not through fmt's pooled (never wiped) buffers.
func writeKey(w io.Writer, display []byte) {
	io.WriteString(w, "\n    ")
	w.Write(display)
	io.WriteString(w, "\n\n")
}

func warnSyncFolder(e *Env, path string) {
	if prov, ok := store.InSyncFolder(path); ok {
		fmt.Fprintf(e.Stderr, "WARNING: %s is inside a %s folder. Syncing the vault file between machines can roll it back "+
			"or fork it; use `coffer backup` for copies instead, or set COFFER_HOME to a local folder.\n", path, prov)
	}
}
