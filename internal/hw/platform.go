package hw

import "fmt"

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
// opened and checked under Previous, then rebased onto this counter by its
// next save (header counter := Read()+1, write, Increment), unless this
// counter is already in use: then the file predates the switch and is
// refused as a rollback.
type SuccessorCounter interface {
	Previous() Counter
}

// ProvisionedCounter is implemented by counters that need a one-time setup
// per machine (a TPM NV index). InUse reports whether the counter has been
// set up or written; Provision sets it up (only at a first setup or a
// rebase: a counter that vanished later is reported, never recreated).
// Counters without it are in use once Read() > 0 and need no setup.
type ProvisionedCounter interface {
	InUse() (bool, error)
	Provision() error
}

// CounterInUse reports whether c has been set up or written on this
// machine (see ProvisionedCounter).
func CounterInUse(c Counter) (bool, error) {
	if p, ok := c.(ProvisionedCounter); ok {
		return p.InUse()
	}
	v, err := c.Read()
	return v > 0, err
}

// PrepareCounter provisions c if it needs a setup that has not happened
// yet. Callers use it only where creating the counter is legitimate: a new
// vault, a restore, an adopted transfer, a rebase.
func PrepareCounter(c Counter) error {
	p, ok := c.(ProvisionedCounter)
	if !ok {
		return nil
	}
	used, err := p.InUse()
	if err != nil || used {
		return err
	}
	return p.Provision()
}
