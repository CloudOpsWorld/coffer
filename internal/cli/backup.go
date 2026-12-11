package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/backup"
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
	force := fs.Bool("force", false, "replace this machine's copy of the vault with the backup")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer restore <file> [--force]")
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
	if _, err := os.Lstat(vp); err == nil && !*force {
		return existsErr(vp, pos[0])
	}
	if _, err := backup.Verify(pos[0], nil); err != nil {
		return backupErr(err)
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
	be, _, ctr := e.Backends(dir)
	restoreFn := backup.Restore
	if *force {
		restoreFn = backup.RestoreForce
	}
	v, m, err := restoreFn(pos[0], rk, vp, pass, be, ctr)
	switch {
	case errors.Is(err, backup.ErrVaultKnownHere):
		return fmt.Errorf("this machine already uses this vault (%s); restoring would roll it back. "+
			"To replace the local copy with the backup, run: coffer restore --force %s", vp, pos[0])
	case errors.Is(err, backup.ErrExists):
		return existsErr(vp, pos[0])
	case err != nil:
		return backupErr(err)
	}
	defer v.Close()
	aside, genesis, aerr := auditRestore(v, lp, pos[0], m, *force)
	fmt.Fprintf(e.Stdout, "Vault restored to %s from %s\n", vp, pos[0])
	fmt.Fprintf(e.Stdout, "  backup generation %d, restored as generation %d (%d items)\n", m.Generation, v.Generation(), m.ItemCount)
	fmt.Fprintf(e.Stdout, "  signing key fingerprint: %s\n", m.Fingerprint)
	if aerr == nil && genesis {
		fmt.Fprintln(e.Stdout, "  audit log: a new log starts here; its first entry records this restore (backup generation,")
		fmt.Fprintln(e.Stdout, "  fingerprint and the backup's log head). Entries written after the backup stay in the")
		fmt.Fprintln(e.Stdout, "  original machine's log.")
	}
	if aside != nil {
		fmt.Fprintf(e.Stdout, "  an audit.log that does not belong to the restored vault (another vault's, or one that does not\n"+
			"  verify against it) was moved aside to %s\n", aside.name)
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
// restored vault:
//   - if the audit log here is this vault's own and verifies against the
//     restored vault (a same-machine restore), the event is appended to it;
//   - otherwise (no log: restore onto a new machine; or a log that is
//     another vault's or does not verify against the restored vault) the log
//     starts anew (clean genesis, vault.StartNewLog): its first entry is the
//     restore event, which also records the backup's log head. A log in the
//     way is moved aside (returned), not quarantined as tampered: restoring
//     is an explicit user action, so `audit verify` shows no warning.
func auditRestore(v *vault.Vault, logPath, from string, m backup.Manifest, force bool) (aside *asideLog, genesis bool, err error) {
	ev := audit.Event{Kind: audit.KindRestore, Item: filepath.Base(from),
		Decision: fmt.Sprintf("source generation %d, backup fingerprint %s", m.Generation, m.Fingerprint),
		Method:   "restore; " + v.Protection()}
	if force {
		ev.Method = "restore --force; " + v.Protection()
	}
	if fi, err := os.Lstat(logPath); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 && ownLog(v, logPath) {
		l, _, err := agent.OpenLog(v, logPath) // verifies: no quarantine
		if err != nil {
			return nil, false, err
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
		return nil, false, err
	}
	if aside, err = moveAsideLog(logPath, "before-restore"); err != nil {
		return nil, false, err
	}
	if aside != nil {
		ev.Key = aside.describe()
	}
	seq, mac, err := v.StartNewLog()
	if err != nil {
		return aside, false, err
	}
	ev.Method += "; backup " + logHeadText(seq, mac)
	return aside, true, startLog(v, logPath, ev)
}

// ownLog reports whether the log at path verifies against v (its keys and
// anchor), i.e. is this vault's own log.
func ownLog(v *vault.Vault, path string) bool {
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	return audit.Verify(path, v.ID(), keys, hs, hm) == nil
}

func existsErr(vp, from string) error {
	return fmt.Errorf("a vault already exists at %s; to replace it with the backup, run: coffer restore --force %s", vp, from)
}
