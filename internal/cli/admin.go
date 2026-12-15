package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"coffer/internal/agent"
	"coffer/internal/backup"
	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/secmem"
	"coffer/internal/store"
)

func noArgs(e *Env, cmd string, args []string) error {
	pos, err := parse(flags(e, cmd), args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("no arguments expected")
	}
	return nil
}

func cmdUnlock(e *Env, args []string) error {
	if err := noArgs(e, "unlock", args); err != nil {
		return err
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if st, err := c.Status(); err == nil && st.Unlocked {
		fmt.Fprintln(e.Stderr, "already unlocked")
		return nil
	}
	pass, err := e.ReadSecret("Vault passphrase: ")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	if len(pass) == 0 {
		return errors.New("empty passphrase")
	}
	info, err := c.Unlock(pass)
	if errors.Is(err, agent.ErrWrongPassphrase) {
		return errors.New("wrong passphrase")
	}
	if err != nil {
		return err
	}
	if info.LogQuarantined != "" {
		fmt.Fprintf(e.Stderr, "WARNING: the audit log failed verification and was moved aside to %s; a new log was started "+
			"from the vault's anchor. Investigate the quarantined file.\n", info.LogQuarantined)
	}
	for _, q := range info.EarlierQuarantined {
		fmt.Fprintf(e.Stderr, "WARNING: an earlier, refused unlock also moved the audit log aside to %s. "+
			"Investigate that file too.\n", q)
	}
	if info.Weak {
		fmt.Fprintln(e.Stderr, "WARNING: no hardware key protects this vault: it is protected by the passphrase alone.")
	}
	fmt.Fprintln(e.Stderr, "unlocked")
	return nil
}

func cmdLock(e *Env, args []string) error {
	if err := noArgs(e, "lock", args); err != nil {
		return err
	}
	c, err := e.Running()
	if err != nil {
		fmt.Fprintln(e.Stderr, "no agent running: the vault is locked")
		return nil
	}
	defer c.Close()
	if err := c.Lock(); err != nil {
		return err
	}
	fmt.Fprintln(e.Stderr, "locked")
	return nil
}

func cmdStatus(e *Env, args []string) error {
	if err := noArgs(e, "status", args); err != nil {
		return err
	}
	vp, err := store.VaultPath()
	if err != nil {
		return err
	}
	if line := statusPending(); line != "" {
		defer fmt.Fprintln(e.Stdout, line)
	}
	c, err := e.Running()
	if err != nil {
		fmt.Fprintln(e.Stdout, "agent:  not running")
		if _, err := os.Stat(vp); err != nil {
			fmt.Fprintf(e.Stdout, "vault:  %s (not created; run `coffer init`)\n", vp)
		} else {
			fmt.Fprintf(e.Stdout, "vault:  %s\nstate:  locked\n", vp)
		}
		// No agent: this process's own selection (same build, same machine).
		dir, err := store.Dir()
		if err != nil {
			return err
		}
		sel := e.Backends(dir)
		printHardware(e, sel.Backend.Name()+", "+hw.StrengthName(sel.Backend.Strength()), sel.PresenceName,
			hw.DescribeCounter(sel.Counter), sel.Notes)
		if sel.Hint != "" {
			fmt.Fprintf(e.Stdout, "hint:   %s\n", clean(sel.Hint))
		}
		return nil
	}
	defer c.Close()
	st, err := c.Status()
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "agent:  running (pid %d), idle re-lock after %s\n", st.PID, st.IdleTimeout)
	fmt.Fprintf(e.Stdout, "vault:  %s\n", st.Vault)
	if st.SSH {
		fmt.Fprintf(e.Stdout, "ssh:    %s\n", st.SSHEndpoint)
	} else {
		fmt.Fprintf(e.Stdout, "ssh:    off (%s; see agent.log)\n", clean(st.SSHOff))
	}
	printHardware(e, st.Backend, st.Presence, st.Counter, st.Notes)
	if !st.Unlocked {
		fmt.Fprintln(e.Stdout, "state:  locked")
		return nil
	}
	fmt.Fprintf(e.Stdout, "state:  unlocked, %d items\n", st.Items)
	if st.Protection != "" {
		fmt.Fprintf(e.Stdout, "protection: %s\n", clean(st.Protection))
	}
	if st.Weak {
		fmt.Fprintln(e.Stdout, "WARNING: passphrase-only protection (no hardware key)")
	}
	printUnavailable(e, "ssh unavailable:", st.SSHUnavailable)
	printUnavailable(e, "git unavailable:", st.GitUnavailable)
	if st.Upgrade {
		what := "hardware device key (" + clean(st.Backend) + ")"
		switch {
		case st.CounterUpgrade != "" && st.Weak:
			what += " and the " + clean(st.CounterUpgrade) + " rollback counter"
		case st.CounterUpgrade != "":
			what = clean(st.CounterUpgrade) + " rollback counter"
		}
		fmt.Fprintf(e.Stdout, "suggestion: this machine has a %s: run `coffer device upgrade` to protect the vault "+
			"with it\n", what)
	}
	return nil
}

// printUnavailable prints the items SSH or git cannot use and why.
func printUnavailable(e *Env, label string, list []string) {
	for i, l := range list {
		head := ""
		if i == 0 {
			head = label
		}
		fmt.Fprintf(e.Stdout, "%-17s %s\n", head, clean(l))
	}
}

// cmdDevicePIN: `coffer device pin` enrolls or changes the presence PIN
// (Linux with a TPM: a detached agent can then confirm with it). The PIN
// is asked twice through pinentry (at least agent.MinPINLen characters);
// the agent checks the current passphrase and a presence confirmation
// (an existing PIN, a fingerprint, or the agent's terminal), enrolls it in
// the TPM and records device-pin. On other OSes it is not needed.
func cmdDevicePIN(e *Env, args []string) error {
	if err := noArgs(e, "device pin", args); err != nil {
		return err
	}
	if e.AskPIN == nil {
		fmt.Fprintln(e.Stdout, "coffer device pin: not needed on this OS (confirmations use the OS prompt)")
		return nil
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	pass, err := e.ReadSecret("Current vault passphrase: ")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	if len(pass) == 0 {
		return errors.New("empty passphrase")
	}
	pin, err := e.AskPIN(fmt.Sprintf("New coffer presence PIN (at least %d characters):", agent.MinPINLen))
	if err != nil {
		return err
	}
	defer secmem.Wipe(pin)
	if len(pin) < agent.MinPINLen || len(pin) > agent.MaxPINLen {
		return fmt.Errorf("the PIN must have %d to %d characters", agent.MinPINLen, agent.MaxPINLen)
	}
	again, err := e.AskPIN("Repeat the new coffer presence PIN:")
	if err != nil {
		return err
	}
	defer secmem.Wipe(again)
	if !bytes.Equal(pin, again) {
		return errors.New("the PINs do not match; nothing was changed")
	}
	err = c.DevicePIN(pass, pin)
	if errors.Is(err, agent.ErrWrongPassphrase) {
		return errors.New("wrong passphrase")
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(e.Stderr, "presence PIN set: a detached agent can now confirm with it")
	return nil
}

// printHardware prints the hardware selection lines of `coffer status`:
// the device backend for new device slots, presence, the machine rollback
// counter, and one line per fallback taken.
func printHardware(e *Env, backend, presence, counter string, notes []string) {
	if backend == "" { // an agent without a selection (older build)
		return
	}
	fmt.Fprintf(e.Stdout, "device: %s\n", clean(backend))
	fmt.Fprintf(e.Stdout, "presence: %s\n", clean(presence))
	fmt.Fprintf(e.Stdout, "counter: %s\n", clean(counter))
	for _, n := range notes {
		fmt.Fprintf(e.Stdout, "fallback: %s\n", clean(n))
	}
}

// cmdDevice: `coffer device upgrade` re-enrolls the vault's device slot with
// this machine's hardware backend (the agent's selection): it asks for the
// current passphrase (checked against the current slot), a presence
// confirmation and the new backend's own prompt, saves (structural) and
// deletes the old device key; audited as device-upgrade from → to.
func cmdDevice(e *Env, args []string) error {
	if len(args) > 0 && args[0] == "pin" {
		return cmdDevicePIN(e, args[1:])
	}
	if len(args) == 0 || args[0] != "upgrade" {
		return usagef("usage: coffer device upgrade | coffer device pin")
	}
	if err := noArgs(e, "device upgrade", args[1:]); err != nil {
		return err
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	pass, err := e.ReadSecret("Current vault passphrase: ")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	if len(pass) == 0 {
		return errors.New("empty passphrase")
	}
	err = c.DeviceUpgrade(pass)
	if errors.Is(err, agent.ErrWrongPassphrase) {
		return errors.New("wrong passphrase")
	}
	if err != nil {
		return err
	}
	if st, err := c.Status(); err == nil && st.Protection != "" {
		fmt.Fprintf(e.Stderr, "device key upgraded: the vault is now protected by %s; the old device key was deleted\n",
			clean(st.Protection))
	} else {
		fmt.Fprintln(e.Stderr, "device key upgraded; the old device key was deleted")
	}
	return nil
}

// unlockedClient connects and fails early (before any prompt) if locked.
func unlockedClient(e *Env) (*agent.Client, error) {
	c, err := connect(e)
	if err != nil {
		return nil, err
	}
	st, err := c.Status()
	if err == nil && !st.Unlocked {
		err = agent.ErrLocked
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func cmdPasswd(e *Env, args []string) error {
	if err := noArgs(e, "passwd", args); err != nil {
		return err
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	cur, err := readCurrentPassphrase(e)
	if err != nil {
		return err
	}
	defer secmem.Wipe(cur)
	pass, err := readNewPassphrase(e, "vault passphrase")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	if err := c.Passwd(cur, pass); err != nil {
		return wrongPassphrase(err)
	}
	fmt.Fprintln(e.Stderr, "passphrase changed")
	return nil
}

// wrongPassphrase turns the agent's wrong-passphrase refusal of a key
// operation into a message saying nothing changed.
func wrongPassphrase(err error) error {
	if errors.Is(err, agent.ErrWrongPassphrase) {
		return errors.New("wrong passphrase; nothing was changed")
	}
	return err
}

// oldBackupsNote is audit F-A's statement about backups made before a
// recovery-key rotation (known limitations §25), verbatim.
const oldBackupsNote = "Backups made before this rotation still open with the old recovery key only, and expose the " +
	"secrets as they were at that time, so destroy them or guard them like the old key, and make a new backup " +
	"now; the new key cannot restore them, and nothing saved from now on can be read with the old key."

// readCurrentPassphrase asks for the current vault passphrase (the agent
// checks it for passwd and rotate-recovery). The caller wipes it.
func readCurrentPassphrase(e *Env) ([]byte, error) {
	pass, err := e.ReadSecret("Current vault passphrase: ")
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errors.New("empty passphrase")
	}
	return pass, nil
}

func cmdRotateRecovery(e *Env, args []string) error {
	fs := flags(e, "rotate-recovery")
	keyOut := fs.String("recovery-key-out", "", "write the new recovery key to this new `file` (mode 0600, outside the data directory) instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("no arguments expected")
	}
	if err := recoveryKeyDest(e, *keyOut); err != nil {
		return err // before the agent rotates anything
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	cur, err := readCurrentPassphrase(e)
	if err != nil {
		return err
	}
	display, err := c.RotateRecovery(cur)
	secmem.Wipe(cur)
	if err != nil {
		return wrongPassphrase(err)
	}
	defer secmem.Wipe(display)
	fp := "(unavailable)"
	if rk, err := recovery.Parse(aliasString(display)); err == nil {
		sk := rk.SigningKey()
		fp = backup.Fingerprint(sk.Public().(ed25519.PublicKey))
		secmem.Wipe(sk)
		rk.Wipe()
	}
	fmt.Fprintln(e.Stdout, "The recovery key was replaced and the vault rekeyed; the old key no longer opens this vault.")
	fmt.Fprintln(e.Stdout, oldBackupsNote)
	fmt.Fprintln(e.Stdout)
	if *keyOut != "" {
		if err := writeKeyFile(*keyOut, display); err != nil {
			return fmt.Errorf("%w. The new key IS in effect but was not saved: run `coffer rotate-recovery` again", err)
		}
		fmt.Fprintf(e.Stdout, "NEW RECOVERY KEY written to %s (readable only by you). Write it down, keep it offline and then delete that file.\n\n", *keyOut)
	} else {
		fmt.Fprintln(e.Stdout, "NEW RECOVERY KEY - shown only this once. Write it down and keep it offline:")
		writeKey(e.Stdout, display)
	}
	fmt.Fprintf(e.Stdout, "Backup-signing fingerprint: %s (changed: make a fresh backup now)\n\n", fp)
	if err := confirmLastGroup(e, display); err != nil {
		return fmt.Errorf("%w. The new key IS in effect: if you did not save it, run `coffer rotate-recovery` again", err)
	}
	fmt.Fprintln(e.Stdout, "Recovery key confirmed. Run `coffer backup --out F` to make a backup under the new key.")
	return nil
}

func cmdRekey(e *Env, args []string) error {
	if err := noArgs(e, "rekey", args); err != nil {
		return err
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Rekey(); err != nil {
		return err
	}
	fmt.Fprintln(e.Stderr, "vault data key and audit log key rotated; make a fresh backup (`coffer backup --out F`)")
	return nil
}

func cmdAudit(e *Env, args []string) error {
	if len(args) == 0 {
		return usagef("usage: coffer audit show [--last N] | coffer audit verify")
	}
	switch args[0] {
	case "show":
		fs := flags(e, "audit show")
		last := fs.Int("last", 20, "show the newest `N` entries")
		pos, err := parse(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) > 0 || *last < 1 {
			return usagef("usage: coffer audit show [--last N]")
		}
		c, err := connect(e)
		if err != nil {
			return err
		}
		defer c.Close()
		evs, err := c.AuditShow(*last)
		if err != nil {
			return err
		}
		for _, ev := range evs {
			parts := []string{strconv.FormatUint(ev.Seq, 10), ev.Time.Local().Format(time.RFC3339), clean(ev.Kind)}
			add := func(k, v string) {
				if v != "" {
					parts = append(parts, k+"="+strconv.Quote(clean(v)))
				}
			}
			add("item", ev.Item)
			add("by", ev.Requester)
			if ev.PID != 0 {
				parts = append(parts, "pid="+strconv.Itoa(ev.PID))
			}
			add("decision", ev.Decision)
			add("method", ev.Method)
			add("key", ev.Key)
			if !ev.Keyed {
				parts = append(parts, "(unkeyed)")
			}
			fmt.Fprintln(e.Stdout, strings.Join(parts, " "))
		}
		return nil
	case "verify":
		if err := noArgs(e, "audit verify", args[1:]); err != nil {
			return err
		}
		c, err := connect(e)
		if err != nil {
			return err
		}
		defer c.Close()
		rep, err := c.AuditVerify()
		if err != nil {
			if errors.Is(err, agent.ErrAuditTampered) {
				return fmt.Errorf("AUDIT LOG TAMPERED - %v. Entries were altered, removed or reordered after they were written; "+
					"keep the file for investigation (the next unlock quarantines it)", err)
			}
			return err
		}
		if rep.Rebased {
			fmt.Fprintf(e.Stdout, "WARNING: this log was rebased: it was started anew from the vault's anchor after a "+
				"verification failure. History before the rebase is in the quarantined file %s (SHA-256 %s).\n",
				clean(rep.QuarantinedName), clean(rep.QuarantinedSHA256))
			if rep.QuarantinedSHA256 == emptySHA256 {
				fmt.Fprintln(e.Stdout, "WARNING: the quarantined file is EMPTY: the audit log was deleted or emptied.")
			}
		}
		fmt.Fprintf(e.Stdout, "audit log OK: %d entries verified, chain anchored in the vault\n", rep.Entries)
		return nil
	}
	return usagef("unknown audit operation %q (show or verify)", args[0])
}

// cmdAgent runs the agent daemon in the foreground (`coffer agent`), or
// stops a running one (`coffer agent stop`).
func cmdAgent(e *Env, args []string) error {
	if len(args) > 0 && args[0] == "stop" {
		if err := noArgs(e, "agent stop", args[1:]); err != nil {
			return err
		}
		stopped, err := stopAgent(e)
		if err != nil {
			return err
		}
		if !stopped {
			fmt.Fprintln(e.Stderr, "no agent running")
		}
		return nil
	}
	fs := flags(e, "agent")
	noSSH := fs.Bool("no-ssh", false, "do not serve the SSH agent protocol")
	spawned := fs.Bool("spawned", false, "(internal) started automatically by a client: if the SSH endpoint is taken, run without SSH instead of failing")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: coffer agent [--no-ssh] | coffer agent stop")
	}
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	// One agent per data directory, for its whole life. Two clients that
	// auto-start an agent at the same moment would otherwise race for the
	// SSH and control endpoints, and the loser could end up serving the
	// control socket without SSH. The second one finds the lock taken and
	// leaves (quietly when auto-started: the first one serves).
	release, err := store.Lock(filepath.Join(dir, "agent"))
	if errors.Is(err, store.ErrBusy) {
		if *spawned {
			fmt.Fprintln(e.Stderr, "coffer agent: another agent already runs for this data directory; exiting")
			return nil
		}
		return errors.New("another coffer agent already runs for this data directory (see `coffer status`; " +
			"stop it with `coffer agent stop`)")
	}
	if err != nil {
		return fmt.Errorf("agent lock: %w", err)
	}
	defer release()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sock, _ := store.SocketPath()
	fmt.Fprintf(e.Stderr, "coffer agent (pid %d) on %s\n", os.Getpid(), sock)
	reason := ""
	if *noSSH {
		reason = "disabled (--no-ssh)"
	}
	err = serveAgent(ctx, e, dir, *noSSH, reason)
	if err != nil && !*noSSH && errors.Is(err, agent.ErrSSHEndpointInUse) {
		if !*spawned {
			return fmt.Errorf("%w; hint: or run `coffer agent --no-ssh` to run without the SSH agent", err)
		}
		// Auto-started: a dead agent would break every command; keep the
		// vault usable and say why SSH is off (agent.log, coffer status).
		fmt.Fprintf(e.Stderr, "WARNING: %v\nWARNING: running WITHOUT the SSH agent\n", err)
		reason := "SSH endpoint held by another process"
		var notes []string
		if w := agent.SSHEndpointWarning(); w != "" { // B-15: in status and every unlock entry
			reason += "; " + w
			notes = append(notes, w)
		}
		err = serveAgent(ctx, e, dir, true, reason, notes...)
	}
	return err
}

func serveAgent(ctx context.Context, e *Env, dir string, noSSH bool, noSSHReason string, notes ...string) error {
	sel := e.Backends(dir)
	sel.Notes = append(sel.Notes, notes...)
	if sel.Hint != "" {
		fmt.Fprintln(e.Stderr, "hint: "+sel.Hint)
	}
	var events hw.Events
	if sel.Events != nil {
		ev, stopEvents, err := sel.Events()
		if err != nil {
			note := fmt.Sprintf("lock events: not watched (%v); the vault is not locked on screen lock or sleep", err)
			fmt.Fprintln(e.Stderr, "WARNING: "+note)
			sel.Notes = append(sel.Notes, note)
		} else {
			events = ev
			defer stopEvents()
		}
	}
	if !noSSH {
		if ssh, err := store.SSHSocketPath(); err == nil {
			if runtime.GOOS == "windows" {
				fmt.Fprintf(e.Stdout, "SSH agent on %s (used by Windows OpenSSH by default)\n", ssh)
			} else {
				fmt.Fprintf(e.Stdout, "SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK\n", ssh)
			}
		}
	}
	srv := &agent.Server{Backend: sel.Backend, Presence: sel.Presence, Counter: sel.Counter, Events: events,
		Notes: sel.Notes, PresenceName: sel.PresenceName, EnrollPIN: sel.EnrollPIN, NoSSH: noSSH, NoSSHReason: noSSHReason,
		LockKDF: e.LockKDF, TeamSyncInterval: e.TeamSyncInterval}
	return srv.Serve(ctx)
}

// emptySHA256 is SHA-256 of no bytes: the quarantined "log" of a deleted /
// emptied log. (A restore onto a machine without the vault's log starts a
// clean log instead: see auditRestore.)
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
