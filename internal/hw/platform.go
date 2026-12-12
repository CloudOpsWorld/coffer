package hw

import (
	"errors"
	"fmt"
	"strings"
)

// Lock events: an OS lock-event source (Task 11; winhw, linuxhw and machw
// emit exactly these strings) makes the agent re-lock the vault.
const (
	EventScreenLock = "screen-lock"
	EventSleep      = "sleep"
)

// Events is a stream of OS lock events (EventScreenLock, EventSleep). It is
// closed when its watcher stops.
type Events <-chan string

// Selection is the hardware chosen for this machine and build (package
// internal/hw/platform; Select lives there, not here, because the per-OS
// packages import hw). Every component falls back to its software
// counterpart on its own; each fallback taken is described in Notes, which
// `coffer status` shows and the init/unlock audit entries record.
//
// Building a Selection has no side effects: no OS prompt, no window, no
// D-Bus connection, and no TPM handle kept open. Backends and presences
// open what they need per operation, so none of them needs closing; only
// the lock-event watcher, which Events starts (agent processes only),
// holds resources until its stop function runs.
type Selection struct {
	Backend  Backend
	Presence Presence
	// Counter is the machine rollback counter that new vaults and counter
	// rebases use (see CounterKind, SuccessorCounter).
	Counter Counter
	// PresenceName describes Presence for `coffer status`.
	PresenceName string
	// Events starts the OS lock/sleep watcher; nil if this platform has
	// none. stop ends it (idempotent).
	Events func() (ev Events, stop func(), err error)
	// Fallback is the backend to enroll instead when Backend.Enroll fails
	// with ErrUnavailable (an unsigned macOS build's Secure Enclave, Windows
	// Hello not set up): passphrase-only. nil when Backend already is it.
	Fallback Backend
	// Notes describes every fallback taken, one line each.
	Notes []string
	// Hint is a one-time setup hint for the user ("" if none).
	Hint string
	// EnrollPIN enrolls or replaces the presence PIN (`coffer device pin`;
	// Linux with a TPM). nil where this platform has no presence PIN.
	EnrollPIN func(pin []byte) error
}

// HardwareAvailable reports whether the selected device backend is
// hardware-backed (`coffer status` then suggests `coffer device upgrade`
// for a weak vault).
func (s Selection) HardwareAvailable() bool {
	return s.Backend != nil && s.Backend.Strength() == StrengthHardware
}

// KindedCounter is implemented by machine counters other than the soft
// one. The vault header records the kind of the counter it was written
// under, so a vault is always checked against the counter that guards it;
// the soft counter's kind is "" (headers written before the field existed).
type KindedCounter interface {
	CounterKind() string
}

// CounterKind returns c's kind ("" for the soft counter and any counter
// that does not name itself).
func CounterKind(c Counter) string {
	if k, ok := c.(KindedCounter); ok {
		return k.CounterKind()
	}
	return ""
}

// CounterKindName is CounterKind for display: "soft" for "".
func CounterKindName(kind string) string {
	if kind == "" {
		return "soft"
	}
	return kind
}

// DescribeCounter describes c for status and audit lines, e.g.
// "dpapi (software)".
func DescribeCounter(c Counter) string {
	if c == nil {
		return "none"
	}
	return fmt.Sprintf("%s (%s)", CounterKindName(CounterKind(c)), StrengthName(c.Strength()))
}

// SuccessorCounter is implemented by a machine counter that replaces an
// earlier counter kind on this machine (the soft counter of Plan 1 and of
// software-only setups). A vault whose header names Previous's kind is
// opened and checked under Previous, unless this counter is already in use
// (then the file predates the switch and is refused as a rollback); only
// an explicit, authenticated action (`coffer device upgrade`) moves it onto
// this counter (header counter := Read()+1, write, Increment).
type SuccessorCounter interface {
	Previous() Counter
}

// ProvisionedCounter is implemented by machine counters that need a setup
// before any vault file names them (a TPM NV index; the DPAPI and Keychain
// counters, whose store is created durably before the first vault write).
// InUse reports whether the counter is set up; one that is not (missing,
// deleted, or for a per-user family: this user has none yet) gives an
// error matching ErrHardwareGone, never (false, nil). Provision returns the
// counter to use, setting it up only if it is not (for a BindableCounter:
// bound to this user's instance, found or created; an existing one is
// reused): only for a new vault, a restore, an adopted transfer or an
// explicit rebase, never on an open (a counter that vanished is reported,
// never recreated there: recreating it would reset the rollback
// protection).
type ProvisionedCounter interface {
	InUse() (bool, error)
	Provision() (Counter, error)
}

// BindableCounter is a counter family whose instances are named by their
// kind (the TPM NV counter: one index per user, kind
// "tpm-nv:0x01acXXXX"). Bind returns the instance a vault header's kind
// names, or false if kind is not of this family. An unbound family
// counter is not in use (ErrHardwareGone) until Provision picks an
// instance.
type BindableCounter interface {
	Bind(kind string) (Counter, bool)
}

// BindCounter returns c bound to kind if c is a family that kind names,
// else c.
func BindCounter(c Counter, kind string) Counter {
	if b, ok := c.(BindableCounter); ok && kind != "" {
		if bc, ok := b.Bind(kind); ok {
			return bc
		}
	}
	return c
}

// CounterInUse reports whether c has been written on this machine (see
// ProvisionedCounter; other counters: Read() > 0, so a counter whose data
// was deleted reads as not in use).
func CounterInUse(c Counter) (bool, error) {
	if p, ok := c.(ProvisionedCounter); ok {
		return p.InUse()
	}
	v, err := c.Read()
	return v > 0, err
}

// PrepareCounter returns the counter a vault being written here for the
// first time uses: for a ProvisionedCounter, Provision's (set up if it is
// not; an existing one, such as this user's TPM NV index, is reused).
// Callers use it only where creating the counter is legitimate: a new
// vault, a restore, an adopted transfer, an explicit rebase.
func PrepareCounter(c Counter) (Counter, error) {
	if p, ok := c.(ProvisionedCounter); ok {
		return p.Provision()
	}
	return c, nil
}

// ErrCounterReplaced: the counter store a vault header names is no longer
// this machine's store (a recovery-key restore replaced an unreadable
// store, or the file comes from another machine's store). Such a file is
// an older copy and is refused. Errors carrying it also match
// ErrHardwareGone.
var ErrCounterReplaced = errors.New("hw: the rollback counter store this vault names was replaced")

// ReplaceableCounter is implemented by machine counters kept in a per-user
// store with an identity (the DPAPI and Keychain counters, package
// storectr). ReplaceStore moves the store aside, never deleting it, and
// returns where it went; the next PrepareCounter creates a new store with
// a new identity, and files naming the old one are refused from then on.
// Only a recovery-key restore (`coffer restore --force`) calls it, and
// only for a store that cannot be read.
type ReplaceableCounter interface {
	ReplaceStore() (aside string, err error)
}

// CounterFamily is kind without its instance part: "dpapi:0123…" and
// "dpapi" are both "dpapi", "tpm-nv:0x01ac1234" is "tpm-nv".
func CounterFamily(kind string) string {
	f, _, _ := strings.Cut(kind, ":")
	return f
}
