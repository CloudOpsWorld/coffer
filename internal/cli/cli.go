// Package cli implements the coffer command-line interface.
//
// Process split (ruling R8): init, restore, backup verify, enroll-request
// and enroll-complete run in-process;
// everything else talks to the agent daemon over its control socket
// (package agent), which owns the unlocked vault, policy and audit log.
//
// Exit codes: 0 ok, 1 error, 2 usage, 3 denied, 4 locked, 5 no way to ask
// for confirmation (the agent has no terminal), 6 locked out. `coffer run`
// exits with the child's code; its own failures are 125 (coffer failed),
// 126 (the command cannot be run) and 127 (command not found), as for
// env(1), so a script can tell them from the child's (audit C-10).
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"coffer/internal/agent"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// Exit codes.
const (
	ExitOK     = 0
	ExitError  = 1
	ExitUsage  = 2
	ExitDenied = 3
	ExitLocked = 4
	// ExitNoPresence: the agent cannot ask for confirmation (no terminal).
	ExitNoPresence = 5
	// ExitLockedOut: the hardware (TPM, Windows Hello, presence PIN) is
	// locked out after too many wrong attempts, or an item lock is in
	// backoff or blocked; the message says how long to wait when that is
	// known.
	ExitLockedOut = 6
	// ExitRunFailed, ExitRunCannotExec, ExitRunNotFound: `coffer run`'s own
	// failures (the child's exit code is passed through, so 1-6 would be
	// ambiguous there).
	ExitRunFailed     = 125
	ExitRunCannotExec = 126
	ExitRunNotFound   = 127
)

// exitCodesHelp is the exit-code list of `coffer help`.
const exitCodesHelp = `exit codes:
  0  ok
  1  error
  2  usage error
  3  denied (a confirmation was refused, wrong item lock password, or a locked field asked for over SSH or git)
  4  the vault is locked (run coffer unlock)
  5  no way to ask for confirmation (run coffer agent in a terminal)
  6  locked out after too many wrong attempts, or item lock backoff or block (the message says how long)
  coffer run: the command's own exit code; coffer's failures are 125,
  126 (the command cannot be run) and 127 (command not found)
`

// noPresenceMsg tells the user how to get presence prompts when the agent
// can only ask on its own terminal (the software fallback; `coffer status`
// says why there is no OS prompt).
var noPresenceMsg = "cannot ask for confirmation: the agent has no terminal. Run `coffer agent` in a terminal " +
	"window and leave it open (this machine has no OS prompt for coffer; see `coffer status`)." + presenceSetupHint

// Env is everything a command touches outside the process: standard
// streams, the terminal, device backends, the agent and the clipboard.
// DefaultEnv returns the production wiring; tests inject their own.
type Env struct {
	Version string

	Stdin          io.Reader
	Stdout, Stderr io.Writer
	StdinTTY       func() bool
	StdoutTTY      func() bool

	// ReadSecret asks for a secret without echo (passphrase, recovery key,
	// item secret). The caller wipes the result.
	ReadSecret func(prompt string) ([]byte, error)
	// AskPIN asks for the presence PIN (`coffer device pin`; pinentry on
	// Linux). nil on OSes without a presence PIN.
	AskPIN func(prompt string) ([]byte, error)
	// ReadLine asks for a non-secret line (with echo), without its newline.
	ReadLine func(prompt string) (string, error)
	// ReadSecretLines asks for a multi-line secret without echo: it reads
	// lines, in one echo-off read where the OS allows, until next (called
	// with each line) reports that no more are needed, and returns them
	// joined by "\n". nil: ReadSecret is called once per line. The caller
	// wipes the result.
	ReadSecretLines func(prompt string, next func(line []byte) bool) ([]byte, error)
	// DiscardInput drops terminal input received but not read (the rest
	// of a paste, lines typed ahead) and reports whether there was any,
	// where the OS can tell (not on Windows). nil: nothing to drop. Run
	// calls it before returning from a command that read the terminal, so
	// no pasted line reaches the shell after coffer exits.
	DiscardInput func() bool

	// Backends returns the hardware selection (device backend, presence,
	// rollback counter, lock events, fallbacks) for the data directory dir
	// (platform.Select in release builds). It must have no side effects:
	// every command calls it, and only the agent starts its Events.
	Backends func(dir string) hw.Selection

	// Connect returns a client to the agent, starting it if needed.
	Connect func() (*agent.Client, error)
	// Running returns a client to an already running agent, or an error if
	// none is reachable (never starts one).
	Running func() (*agent.Client, error)

	Clipboard  Clipboard
	ClearAfter time.Duration // clipboard auto-clear delay

	// RecoveryKeyToPipe lets init and rotate-recovery print the recovery
	// key to a stdout that is not a terminal. Only test-hook builds set it;
	// otherwise the key goes to a terminal or to --recovery-key-out (C-07).
	RecoveryKeyToPipe bool

	// LockKDF is the Argon2id parameters of new item locks, passed to the
	// agent this process runs (`coffer agent`); zero: the default
	// (vault.DefaultLockKDF). Only test-hook builds set it.
	LockKDF vault.LockKDF

	// TeamSyncInterval is how often the agent this process runs syncs its
	// team and runs its re-share jobs in the background (0: the default,
	// agent.DefaultTeamSyncInterval). Only test-hook builds set it.
	TeamSyncInterval time.Duration
}

// usageError makes Run exit with ExitUsage.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

// runFailure wraps an error of `coffer run` itself (before the child
// runs): reported as usual, but with exit code ExitRunFailed.
type runFailure struct{ err error }

func (r runFailure) Error() string { return r.err.Error() }
func (r runFailure) Unwrap() error { return r.err }

// exitError carries an explicit exit code (e.g. a child's, for run) without
// a message.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

type command struct {
	name, args, help string
	run              func(e *Env, args []string) error
}

var commands []command

func init() {
	commands = []command{
		{"init", "[--recovery-key-out FILE] [--allow-weak]", "create a new vault (the recovery key is shown on the terminal, or written to FILE)", cmdInit},
		{"unlock", "", "unlock the vault in the agent", cmdUnlock},
		{"lock", "", "lock the vault", cmdLock},
		{"status", "", "show agent and vault state", cmdStatus},
		{"add", addArgs, "add an item of a type (see types): each field not given by a flag is asked for (secret ones without echo); --stdin reads the main field instead; a multi-line value (a PGP or encryption key, a recovery phrase) comes from --file f=PATH, --stdin if it is the main field, or is pasted at its prompt: a key block up to its -----END line, other text up to a line holding only \".\"", cmdAdd},
		{"edit", editArgs, "change an item: fields, their protection, its type, name, tags or policy", cmdEdit},
		{"rm", "<name>", "delete an item", cmdRm},
		{"ls", "[--type T] [--tag t]", "list items (no secrets)", cmdLs},
		{"show", "<name>", "show an item's metadata and fields (no secret or locked value)", cmdShow},
		{"types", "", "list the item types with their fields' kind and protection", cmdTypes},
		{"gen-ssh-key", "<name> [--kind ed25519|ecdsa-p256|rsa-4096] [--grace N] [--tag t]...", "generate an SSH key in the vault; prints the public key", cmdGenSSHKey},
		{"import-ssh-key", "<name> <file> [--grace N] [--tag t]...", "import an SSH private key file", cmdImportSSHKey},
		{"get", "<name> [--field f] [--reveal|--copy [--no-clear]]", "write a field (default: the main one) to stdout, or copy it", cmdGet},
		{"copy", "<name> [--field f] [--no-clear]", "copy a field (default: the main one) to the clipboard (cleared after 30 s, or at once on Ctrl-C)", cmdCopy},
		{"totp", "<name> [--field f]", "show the current TOTP code (the seed never leaves the agent)", cmdTOTP},
		{"item-lock", "<name> [--fields f,g] | --change | --remove", "lock fields with an item lock password (no recovery if forgotten), change it, or remove the lock", cmdItemLock},
		{"history", "<name>|<id> [--since RFC3339|duration] [--limit N]", historyHelp, cmdHistory},
		{"run", "--env NAME=item[:field]... -- cmd [args]", "run a command with secrets in its environment", cmdRun},
		{"git-credential", "get|store|erase", "git credential helper", cmdGitCredential},
		{"backup", "--out F | verify F [--deep]", "write or verify a signed backup", cmdBackup},
		{"restore", "<file> [--force [--replace-different-vault]] [--allow-weak]", "restore the vault from a backup (needs the recovery key)", cmdRestore},
		{"passwd", "", "change the vault passphrase (asks for the current one first)", cmdPasswd},
		{"rotate-recovery", "[--recovery-key-out FILE]", "replace the recovery key and rekey the vault (asks for the passphrase; older backups keep the old key)", cmdRotateRecovery},
		{"rekey", "", "rotate the vault data and audit keys", cmdRekey},
		{"device", "upgrade|pin", "upgrade: move the vault to this machine's hardware key and counter; pin: set the presence PIN (Linux)", cmdDevice},
		{"audit", "show [--last N] | verify", "show or verify the audit log", cmdAudit},
		{"agent", "[--no-ssh]", "run the agent in the foreground", cmdAgent},
		{"enroll-request", "[--code-file FILE] [--allow-weak]", "new machine: start enrolling from another machine's vault (prints a code)", cmdEnrollRequest},
		{"enroll-approve", "<code>|--code-file F --out FILE", "old machine: approve a new machine's enrollment code", cmdEnrollApprove},
		{"enroll-complete", "<vault-file> [--allow-weak]", "new machine: adopt the transfer file copied from the old machine", cmdEnrollComplete},
		{"team", "<sub-command> (coffer team help)", "team sharing: found or join a team, invite and admit members, share items, request and approve access", cmdTeam},
		{"version", "", "print the version", cmdVersion},
	}
}

// Run executes one coffer command and returns its exit code.
func Run(args []string, e *Env) int {
	if len(args) == 0 {
		printUsage(e.Stderr)
		return ExitUsage
	}
	switch args[0] {
	case "help", "-h", "--help", "-help":
		printUsage(e.Stdout)
		return ExitOK
	}
	for _, c := range commands {
		if c.name == args[0] {
			e, finish := trackInput(e)
			defer finish()
			return report(e, c.name, c.run(e, args[1:]))
		}
	}
	fmt.Fprintf(e.Stderr, "coffer: unknown command %q\n", args[0])
	printUsage(e.Stderr)
	return ExitUsage
}

// trackInput returns a copy of e whose ReadLine, ReadSecret and
// ReadSecretLines note that they were used, and finish, which then drops unread terminal input
// (e.DiscardInput): a multi-line paste coffer did not take (into a
// one-line prompt, or past an END line) never reaches the shell.
func trackInput(e *Env) (*Env, func()) {
	if e.DiscardInput == nil {
		return e, func() {}
	}
	used := false
	c := *e
	rl, rs, rsl := e.ReadLine, e.ReadSecret, e.ReadSecretLines
	if rl != nil {
		c.ReadLine = func(p string) (string, error) { used = true; return rl(p) }
	}
	if rs != nil {
		c.ReadSecret = func(p string) ([]byte, error) { used = true; return rs(p) }
	}
	if rsl != nil {
		c.ReadSecretLines = func(p string, next func([]byte) bool) ([]byte, error) { used = true; return rsl(p, next) }
	}
	return &c, func() {
		if used {
			e.DiscardInput()
		}
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: coffer <command> [arguments]\n\ncommands:")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-16s %s\n  %-16s   %s\n", c.name, c.args, "", c.help)
	}
	fmt.Fprint(w, "\n"+exitCodesHelp)
}

// report prints err (if any) and maps it to an exit code.
func report(e *Env, cmd string, err error) int {
	var ue usageError
	var xe exitError
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, flag.ErrHelp):
		return ExitUsage // the FlagSet already printed its usage
	case errors.As(err, new(runFailure)):
		// coffer run's own failure: the usual message, exit 125 (C-10).
		report(e, cmd, errors.Unwrap(err))
		return ExitRunFailed
	case errors.As(err, &ue):
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(ue.msg))
		return ExitUsage
	case errors.As(err, &xe):
		return xe.code
	case errors.Is(err, agent.ErrWrongLockPassword):
		fmt.Fprintf(e.Stderr, "coffer %s: wrong lock password\n", cmd)
		return ExitDenied
	case errors.Is(err, agent.ErrItemLocked):
		msg, _ := strings.CutPrefix(err.Error(), agent.ErrItemLocked.Error()+": ")
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(msg))
		return ExitDenied
	case errors.Is(err, agent.ErrLockedOut), errors.As(err, new(*hw.LockoutError)):
		// Before ErrUnavailable: a presence may wrap a lockout in it.
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(err.Error()))
		return ExitLockedOut
	case errors.Is(err, agent.ErrDeviceUnavailable):
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(err.Error()))
		return ExitError
	case errors.Is(err, agent.ErrPresenceUnavailable):
		// Only the agent's "cannot ask" (C-09): an in-process hw.ErrUnavailable
		// (a backend that cannot make a key, pinentry missing) falls through
		// and is shown as it is.
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, noPresenceMsg)
		return ExitNoPresence
	case errors.Is(err, agent.ErrDenied), errors.Is(err, hw.ErrDenied):
		fmt.Fprintf(e.Stderr, "coffer %s: denied\n", cmd)
		return ExitDenied
	case errors.Is(err, agent.ErrLocked):
		fmt.Fprintf(e.Stderr, "coffer %s: the vault is locked; run `coffer unlock`\n", cmd)
		return ExitLocked
	case errors.Is(err, agent.ErrNotFound):
		msg := "no such item"
		if d, ok := strings.CutPrefix(err.Error(), agent.ErrNotFound.Error()+": "); ok {
			msg = d // e.g. item has no field "x"
		}
		fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(msg))
		return ExitError
	}
	fmt.Fprintf(e.Stderr, "coffer %s: %s\n", cmd, clean(err.Error()))
	return ExitError
}

// flags returns a FlagSet for subcommand cmd that reports errors (not exits).
func flags(e *Env, cmd string) *flag.FlagSet {
	fs := flag.NewFlagSet("coffer "+cmd, flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	return fs
}

// parse parses args with interspersed flags and positionals (flag stops at
// the first positional; we continue after it). "--" ends flag parsing.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// Did Parse stop at "--"? Then everything after it is positional.
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// keyValues parses k=v pairs (fields). An empty value is allowed (edit uses
// it to delete a field).
func keyValues(kvs []string) (map[string]string, error) {
	if len(kvs) == 0 {
		return nil, nil
	}
	m := map[string]string{}
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, usagef("--field wants key=value, got %q", kv)
		}
		m[k] = v
	}
	return m, nil
}

// connect returns a client to the agent (starting it if needed).
func connect(e *Env) (*agent.Client, error) {
	c, err := e.Connect()
	if err != nil {
		if dir, derr := store.Dir(); derr == nil {
			return nil, fmt.Errorf("cannot reach the agent: %w (see %s)", err, filepath.Join(dir, "agent.log"))
		}
		return nil, fmt.Errorf("cannot reach the agent: %w", err)
	}
	return c, nil
}

// clean sanitises vault-originated text for display (policy.Clean).
// policy.Clean caps its result at 256 runes; clean applies it to each
// 256-rune chunk, so long values (an RSA public key, audit lines) are shown
// in full with the same filtering.
func clean(s string) string {
	r := []rune(s)
	if len(r) <= 256 {
		return policy.Clean(s)
	}
	var b strings.Builder
	for i := 0; i < len(r); i += 256 {
		b.WriteString(policy.Clean(string(r[i:min(i+256, len(r))])))
	}
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func cmdVersion(e *Env, args []string) error {
	fs := flags(e, "version")
	if pos, err := parse(fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return usagef("no arguments expected")
	}
	fmt.Fprintln(e.Stdout, "coffer", e.Version)
	return nil
}
