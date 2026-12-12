package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// cmdBackup: `backup --out F` goes through the agent (which saves, writes
// the signed backup and audits it); `backup verify F [--deep]` runs
// in-process and needs no agent.
func cmdBackup(e *Env, args []string) error {
	if len(args) > 0 && args[0] == "verify" {
		return cmdBackupVerify(e, args[1:])
	}
	fs := flags(e, "backup")
	out := fs.String("out", "", "write the backup to this `file` (conventionally *"+backup.Ext+")")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *out == "" {
		return usagef("usage: coffer backup --out F | coffer backup verify F [--deep]")
	}
	if err := outsideDataDir(*out, "the backup"); err != nil {
		return err
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Backup(*out); err != nil {
		return err
	}
	m, err := backup.Verify(*out, nil)
	if err != nil {
		return fmt.Errorf("backup written to %s but does not verify: %w", *out, err)
	}
	fmt.Fprintf(e.Stdout, "backup written to %s\n", *out)
	printManifest(e.Stdout, m)
	return nil
}

func printManifest(w io.Writer, m backup.Manifest) {
	fmt.Fprintf(w, "  vault id:    %s\n", m.VaultID)
	fmt.Fprintf(w, "  generation:  %d\n", m.Generation)
	fmt.Fprintf(w, "  created:     %s\n", m.Created.Local().Format(time.RFC3339))
	fmt.Fprintf(w, "  items:       %d\n", m.ItemCount)
	fmt.Fprintf(w, "  signing key fingerprint: %s\n", m.Fingerprint)
}

func cmdBackupVerify(e *Env, args []string) error {
	fs := flags(e, "backup verify")
	deep := fs.Bool("deep", false, "also decrypt every item with the recovery key (a full test restore in memory)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer backup verify F [--deep]")
	}
	var m backup.Manifest
	if *deep {
		rk, err := readRecoveryKey(e)
		if err != nil {
			return err
		}
		m, err = backup.VerifyDeep(pos[0], rk)
		rk.Wipe()
		if err != nil {
			return backupErr(err)
		}
		fmt.Fprintln(e.Stdout, "backup OK (signature, hash and every item verified with the recovery key)")
	} else {
		if m, err = backup.Verify(pos[0], nil); err != nil {
			return backupErr(err)
		}
		fmt.Fprintln(e.Stdout, "backup integrity OK (signature and hash)")
	}
	printManifest(e.Stdout, m)
	if !*deep {
		fmt.Fprintln(e.Stdout, "Compare the fingerprint with the one shown next to your recovery key; use --deep to check against the key itself.")
	}
	return nil
}

func backupErr(err error) error {
	switch {
	case errors.Is(err, backup.ErrSignature):
		return errors.New("backup signature does NOT verify (wrong recovery key, or the file was altered)")
	case errors.Is(err, backup.ErrFormat):
		return fmt.Errorf("not a valid coffer backup: %w", err)
	case errors.Is(err, vault.ErrNoSlot), errors.Is(err, vault.ErrFormat):
		return fmt.Errorf("the recovery key does not open this backup: %w", err)
	}
	return err
}

// cmdRestore restores the configured vault from a backup, in-process
// (backup.Restore holds store.Lock on the vault path), after stopping any
// running agent.
func cmdRestore(e *Env, args []string) error {
	fs := flags(e, "restore")
	force := fs.Bool("force", false, "replace this machine's copy of the vault with the backup (the current file is kept as <vault>.replaced-<time>)")
	allowWeak := fs.Bool("allow-weak", false, allowWeakHelp)
	replaceOther := fs.Bool("replace-different-vault", false, "with --force: replace the vault at the configured path even if it is a DIFFERENT vault than the backup's")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || (*replaceOther && !*force) {
		return usagef("usage: coffer restore <file> [--force [--replace-different-vault]]")
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	lp, err := store.LogPath()
	if err != nil {
		return err
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	// Cheap checks before stopping the agent or asking for secrets.
	bm, err := backup.Verify(pos[0], nil)
	if err != nil {
		return backupErr(err)
	}
	if _, err := os.Lstat(vp); err == nil {
		if !*force {
			return existsErr(vp, pos[0])
		}
		if err := sameVaultOrAllowed(vp, bm, pos[0], *replaceOther); err != nil {
			return err
		}
	}
	if _, err := stopAgent(e); err != nil {
		return err
	}
	rk, err := readRecoveryKey(e)
	if err != nil {
		return err
	}
	defer rk.Wipe()
	pass, err := readNewPassphrase(e, "vault passphrase for this machine")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	sel := e.Backends(dir)
	restoreFn := backup.Restore
	if *force {
		restoreFn = backup.RestoreForce
	}
	// --force never overwrites: the current file is moved aside first (and
	// put back if the restore fails). Its device key is left alone, so the
	// moved file stays as openable as it was.
	replaced := ""
	if *force {
		if _, err := os.Lstat(vp); err == nil {
			replaced = vp + ".replaced-" + time.Now().UTC().Format("20060102T150405.000Z")
			if _, err := os.Lstat(replaced); err == nil {
				return fmt.Errorf("%s exists; try again in a second", replaced)
			}
			if err := store.Rename(vp, replaced); err != nil {
				return fmt.Errorf("cannot move the current vault aside: %w", err)
			}
		}
	}
	var v *vault.Vault
	var m backup.Manifest
	err = enrollWith(e, &sel, *allowWeak, func(be hw.Backend) error {
		var err error
		v, m, err = restoreFn(pos[0], rk, vp, pass, be, sel.Counter)
		return err
	})
	if err != nil && replaced != "" {
		if _, serr := os.Lstat(vp); os.IsNotExist(serr) {
			if rerr := store.Rename(replaced, vp); rerr != nil {
				fmt.Fprintf(e.Stderr, "WARNING: the restore failed and putting the previous vault back failed too: it is at %s; "+
					"rename it to %s (%v)\n", replaced, vp, rerr)
			}
		} else {
			fmt.Fprintf(e.Stderr, "WARNING: the previous vault was kept as %s\n", replaced)
		}
	}
	switch {
	case errors.Is(err, backup.ErrVaultKnownHere), errors.Is(err, backup.ErrExists):
		// R20: "known here" now means a vault file exists at vp.
		return existsErr(vp, pos[0])
	case err != nil:
		return backupErr(err)
	}
	defer v.Close()
	aside, quarantined, genesis, aerr := auditRestore(v, lp, pos[0], m, *force)
	fmt.Fprintf(e.Stdout, "Vault restored to %s from %s\n", vp, pos[0])
	fmt.Fprintf(e.Stdout, "  backup generation %d, restored as generation %d (%d items)\n", m.Generation, v.Generation(), m.ItemCount)
	fmt.Fprintf(e.Stdout, "  signing key fingerprint: %s\n", m.Fingerprint)
	if replaced != "" {
		// The machine rollback counter is now past the moved file's counter
		// (M-new-2; R20: one counter per machine, so this holds whether it
		// was this vault or another): it is evidence, not a usable vault.
		fmt.Fprintf(e.Stdout, "  the previous vault file was moved aside to %s: kept for inspection; this machine will refuse to open it again\n", filepath.Base(replaced))
	}
	if a := v.CounterReplaced(); a != "" {
		fmt.Fprintf(e.Stdout, "  this machine's rollback counter could not be read: it was moved aside to %s (kept as\n", a)
		fmt.Fprintln(e.Stdout, "  evidence) and a new counter started; copies of the vault from before this restore are refused")
	}
	if aerr == nil && genesis {
		fmt.Fprintln(e.Stdout, "  audit log: a new log starts here; its first entry records this restore (backup generation,")
		fmt.Fprintln(e.Stdout, "  fingerprint and the backup's log head). Entries written after the backup stay in the")
		fmt.Fprintln(e.Stdout, "  original machine's log.")
	}
	if aside != nil {
		fmt.Fprintf(e.Stdout, "  an audit.log of another vault was moved aside to %s (recorded in the restore entry)\n", aside.name)
	}
	if quarantined != "" {
		fmt.Fprintf(e.Stderr, "WARNING: this vault's audit log failed verification and was moved aside to %s; a new log was "+
			"started from the vault's anchor. Investigate the quarantined file.\n", quarantined)
	}
	fmt.Fprintln(e.Stdout)
	fmt.Fprintln(e.Stdout, "IMPORTANT: the restored vault still accepts the recovery key you just typed, and any")
	fmt.Fprintln(e.Stdout, "copy of that key or of older backups keeps working. Run now:")
	fmt.Fprintln(e.Stdout)
	fmt.Fprintln(e.Stdout, "    coffer unlock && coffer rotate-recovery")
	fmt.Fprintln(e.Stdout)
	fmt.Fprintln(e.Stdout, "then make a fresh backup (`coffer backup --out F`).")
	if aerr != nil {
		return fmt.Errorf("restore completed but was NOT recorded in the audit log: %w", aerr)
	}
	return nil
}

// auditRestore records a keyed restore event (backup file, source
// generation, backup fingerprint, device protection) anchored in the
// restored vault. What happens to an audit log already here depends on
// whose it is (audit.KeyedBy: the log file carries no vault id, so a log is
// this vault's if any keyed entry verifies under the restored vault's log
// keys):
//   - no log (restore onto a new machine): clean genesis (vault.StartNewLog);
//     the restore event is the first entry and records the backup's log head;
//   - another vault's log (no entry under our keys): moved aside as
//     audit.log.before-restore-<ts> (name and SHA-256 recorded in the restore
//     entry), then clean genesis; no tamper warning;
//   - this vault's log: agent.OpenLog verifies it against the restored
//     anchor; if it verifies the event is appended (same-machine restore);
//     if it does not, it is quarantined and rebased as on unlock, so
//     tampering stays visible (`audit verify` warns). quarantined is then
//     the quarantined file.
func auditRestore(v *vault.Vault, logPath, from string, m backup.Manifest, force bool) (aside *asideLog, quarantined string, genesis bool, err error) {
	ev := audit.Event{Kind: audit.KindRestore, Item: filepath.Base(from),
		Decision: fmt.Sprintf("source generation %d, backup fingerprint %s", m.Generation, m.Fingerprint),
		Method:   "restore; " + v.Protection()}
	if force {
		ev.Method = "restore --force; " + v.Protection()
	}
	if a := v.CounterReplaced(); a != "" {
		ev.Method += "; the unreadable rollback counter was moved aside to " + a + " and a new counter store started"
	}
	own, err := ownLog(v, logPath)
	if err != nil {
		return nil, "", false, err
	}
	if own {
		l, q, err := agent.OpenLog(v, logPath)
		if err != nil {
			return nil, "", false, err
		}
		defer l.Close()
		key := v.LogKey()
		defer secmem.Wipe(key)
		seq, mac, err := l.Append(key, ev)
		if err == nil {
			err = v.SetLogHead(seq, mac)
		}
		if err == nil {
			err = v.Save()
		}
		return nil, q, false, err
	}
	if aside, err = moveAsideLog(logPath, "before-restore"); err != nil {
		return nil, "", false, err
	}
	if aside != nil {
		ev.Key = aside.describe()
	}
	seq, mac, err := v.StartNewLog()
	if err != nil {
		return aside, "", false, err
	}
	ev.Method += "; backup " + logHeadText(seq, mac)
	return aside, "", true, startLog(v, logPath, ev)
}

// ownLog reports whether the log at path was written by v (audit.KeyedBy
// under v's log keys). A path that exists but is not a regular file is an
// error.
func ownLog(v *vault.Vault, path string) (bool, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("the audit log %s is not a regular file", path)
	}
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	return audit.KeyedBy(path, keys)
}

// sameVaultOrAllowed refuses a --force restore over a vault file that is
// not the backup's vault (different vault id, or not a readable vault)
// unless replaceOther (--replace-different-vault) is set.
func sameVaultOrAllowed(vp string, bm backup.Manifest, from string, replaceOther bool) error {
	b, err := os.ReadFile(vp)
	var fi vault.FileInfo
	if err == nil {
		fi, err = vault.InspectFile(b)
	}
	if err == nil && hex.EncodeToString(fi.VaultID) == bm.VaultID {
		return nil
	}
	if replaceOther {
		return nil
	}
	what := ""
	if err != nil {
		what = fmt.Sprintf("is not a readable coffer vault (%v)", err)
	} else {
		what = fmt.Sprintf("is a DIFFERENT vault:\n    vault there:  id %s, fingerprint %s\n    the backup:   id %s, fingerprint %s\n",
			hex.EncodeToString(fi.VaultID), backup.Fingerprint(fi.BackupSignPub), bm.VaultID, bm.Fingerprint)
	}
	return fmt.Errorf("the vault at %s %s"+
		"restoring would replace it (its items are not in this backup). Nothing was changed. If you really want "+
		"to replace it, run: coffer restore --force --replace-different-vault %s (the current file is kept as %s.replaced-<time>)",
		vp, what, from, filepath.Base(vp))
}

func existsErr(vp, from string) error {
	return fmt.Errorf("a vault already exists at %s; to replace it with the backup, run: coffer restore --force %s", vp, from)
}
