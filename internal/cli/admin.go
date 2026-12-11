package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"coffer/internal/agent"
	"coffer/internal/backup"
	"coffer/internal/crypto/recovery"
	"coffer/internal/ipc"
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
	c, err := e.Running()
	if err != nil {
		fmt.Fprintln(e.Stdout, "agent:  not running")
		if _, err := os.Stat(vp); err != nil {
			fmt.Fprintf(e.Stdout, "vault:  %s (not created; run `coffer init`)\n", vp)
		} else {
			fmt.Fprintf(e.Stdout, "vault:  %s\nstate:  locked\n", vp)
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
	if !st.Unlocked {
		fmt.Fprintln(e.Stdout, "state:  locked")
		return nil
	}
	fmt.Fprintf(e.Stdout, "state:  unlocked, %d items\n", st.Items)
	if st.Weak {
		fmt.Fprintln(e.Stdout, "WARNING: passphrase-only protection (no hardware key)")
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
	pass, err := readNewPassphrase(e, "vault passphrase")
	if err != nil {
		return err
	}
	defer secmem.Wipe(pass)
	if err := c.Passwd(pass); err != nil {
		return err
	}
	fmt.Fprintln(e.Stderr, "passphrase changed")
	return nil
}

func cmdRotateRecovery(e *Env, args []string) error {
	if err := noArgs(e, "rotate-recovery", args); err != nil {
		return err
	}
	c, err := unlockedClient(e)
	if err != nil {
		return err
	}
	defer c.Close()
	display, err := c.RotateRecovery()
	if err != nil {
		return err
	}
	defer secmem.Wipe(display)
	fp := "(unavailable)"
	if rk, err := recovery.Parse(aliasString(display)); err == nil {
		sk := rk.SigningKey()
		fp = backup.Fingerprint(sk.Public().(ed25519.PublicKey))
		secmem.Wipe(sk)
		rk.Wipe()
	}
	fmt.Fprintln(e.Stdout, "The recovery key was replaced; the old one no longer opens this vault (older backups still need the OLD key).")
	fmt.Fprintln(e.Stdout)
	fmt.Fprintln(e.Stdout, "NEW RECOVERY KEY - shown only this once. Write it down and keep it offline:")
	writeKey(e.Stdout, display)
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
			if strings.Contains(err.Error(), "log tampered") {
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
				fmt.Fprintln(e.Stdout, "WARNING: the quarantined file is EMPTY: expected right after `coffer restore` onto a machine "+
					"without the vault's log; otherwise the audit log was deleted or emptied.")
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
		c, err := e.Running()
		if err != nil {
			fmt.Fprintln(e.Stderr, "no agent running")
			return nil
		}
		defer c.Close()
		if err := c.Shutdown(); err != nil {
			return err
		}
		fmt.Fprintln(e.Stderr, "agent stopped")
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sock, _ := store.SocketPath()
	fmt.Fprintf(e.Stderr, "coffer agent (pid %d) on %s\n", os.Getpid(), sock)
	err = serveAgent(ctx, e, dir, *noSSH)
	if err != nil && !*noSSH && isSSHEndpointErr(err) {
		if !*spawned {
			return fmt.Errorf("%w\nhint: or run `coffer agent --no-ssh` to run without the SSH agent", err)
		}
		// Auto-started: a dead agent would break every command; keep the
		// vault usable and say why SSH is off (agent.log).
		fmt.Fprintf(e.Stderr, "WARNING: %v\nWARNING: running WITHOUT the SSH agent\n", err)
		err = serveAgent(ctx, e, dir, true)
	}
	return err
}

func serveAgent(ctx context.Context, e *Env, dir string, noSSH bool) error {
	be, pr, ctr := e.Backends(dir)
	if !noSSH {
		if ssh, err := store.SSHSocketPath(); err == nil {
			if runtime.GOOS == "windows" {
				fmt.Fprintf(e.Stdout, "SSH agent on %s (used by Windows OpenSSH by default)\n", ssh)
			} else {
				fmt.Fprintf(e.Stdout, "SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK\n", ssh)
			}
		}
	}
	srv := &agent.Server{Backend: be, Presence: pr, Counter: ctr, NoSSH: noSSH}
	return srv.Serve(ctx)
}

// isSSHEndpointErr reports whether Serve failed because the SSH agent
// endpoint is taken (agent.Server.listenSSH wraps ipc.ErrInUse with an
// "SSH agent" message; the control socket's ErrInUse is returned bare).
func isSSHEndpointErr(err error) bool {
	return errors.Is(err, ipc.ErrInUse) && strings.Contains(err.Error(), "SSH agent")
}

// emptySHA256 is SHA-256 of no bytes: the quarantined "log" of a vault
// restored onto a machine without its log - or of a deleted / emptied log.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
