package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/crypto/recovery"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// cmdInit creates the vault in-process (vault.Create holds store.Lock on the
// vault path). The recovery key is printed exactly once.
func cmdInit(e *Env, args []string) error {
	fs := flags(e, "init")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("no arguments expected")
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
	be, _, ctr := e.Backends(dir)
	v, rk, err := vault.Create(vp, pass, be, ctr)
	if err != nil {
		return err
	}
	defer v.Close()
	defer rk.Wipe()

	fmt.Fprintf(e.Stdout, "Vault created: %s\n\n", vp)
	display := showRecoveryKey(e.Stdout, rk, backup.Fingerprint(v.BackupSigningPublic()))
	defer secmem.Wipe(display)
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
	if err := auditInit(e, v); err != nil {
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
func auditInit(e *Env, v *vault.Vault) error {
	lp, err := store.LogPath()
	if err != nil {
		return err
	}
	aside, err := moveAsideLog(lp, "previous")
	if err != nil {
		return err
	}
	ev := audit.Event{Kind: audit.KindEnroll, Item: "vault created", Decision: "init", Method: v.Protection()}
	if aside != nil {
		ev.Key = aside.describe()
		fmt.Fprintf(e.Stdout, "An audit.log left over from an earlier vault was moved aside to %s.\n", aside.name)
	}
	return startLog(v, lp, ev)
}

// showRecoveryKey prints the recovery key (the only time it is shown) and
// the backup-signing fingerprint, returning the display form for
// confirmation (the caller wipes it).
func showRecoveryKey(w io.Writer, rk *recovery.Key, fingerprint string) []byte {
	display := []byte(rk.String())
	fmt.Fprintln(w, "RECOVERY KEY - shown only this once. Write it down and keep it offline;")
	fmt.Fprintln(w, "it is the only way to restore a backup or recover a lost device:")
	writeKey(w, display)
	fmt.Fprintf(w, "Backup-signing fingerprint: %s\n", fingerprint)
	fmt.Fprintln(w, "(`coffer backup verify` shows this fingerprint for backups signed by this vault.)")
	fmt.Fprintln(w)
	return display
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
