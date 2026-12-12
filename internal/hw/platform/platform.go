// Package platform selects the hardware coffer uses on this machine
// (Task 11): Select returns an hw.Selection built from the per-OS packages
// (winhw, linuxhw/tpmhw, machw), falling back to package soft component by
// component and describing every fallback.
//
// It is a package of its own, not part of hw as the plan's file list has
// it, because the per-OS packages import hw (the same reason soft.Default
// lives in soft, ruling R10).
//
// Selection is a pure decision over probes: select_<os>.go supplies the
// real probes; tests supply simulated ones. Probing never prompts and keeps
// nothing open (see hw.Selection).
package platform

import (
	"context"
	"errors"
	"fmt"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// terminalPresenceName describes soft's interactive presence.
const terminalPresenceName = "terminal prompt (the vault passphrase, typed on the agent's own terminal)"

// probe describes one platform's hardware. A nil function means the
// platform has no such component (the soft one is used, without a note).
type probe struct {
	// backendName names the hardware device backend in notes.
	backendName string
	// backend returns the hardware device backend, or why there is none.
	backend func() (hw.Backend, error)
	// hint turns a backend error into a one-time setup hint ("" if none).
	hint func(error) string
	// presence returns the OS presence and its display name, or why there
	// is none.
	presence func() (hw.Presence, string, error)
	// counter returns the machine counter of kind counterKind, or why there
	// is none.
	counter     func() (hw.Counter, error)
	counterKind string
	// events starts the lock-event watcher (agent processes only).
	events func() (hw.Events, func(), error)
	// notes are platform notes that are not fallbacks of a probe (e.g. a
	// macOS build without cgo).
	notes []string
	// enrollPIN enrolls the presence PIN (nil: none on this platform).
	enrollPIN func(pin []byte) error
}

// choose builds the Selection for data directory dir from p.
// Soft is the all-software selection for dir (package soft: passphrase-only
// device slot, terminal presence, soft counter), with no notes: test-hook
// builds use it so that tests never reach the OS hardware.
func Soft(dir string) hw.Selection { return choose(dir, probe{}) }

func choose(dir string, p probe) hw.Selection {
	sb, sp, sc := soft.Default(dir)
	sel := hw.Selection{Backend: sb, Presence: sp, Counter: sc, PresenceName: terminalPresenceName,
		Notes: append([]string(nil), p.notes...)}
	note := func(format string, a ...any) { sel.Notes = append(sel.Notes, fmt.Sprintf(format, a...)) }
	if p.backend != nil {
		be, err := p.backend()
		if err != nil {
			note("device key: %s is not available (%v); new vaults are protected by the passphrase alone", p.backendName, err)
			if p.hint != nil {
				sel.Hint = p.hint(err)
			}
		} else {
			sel.Backend, sel.Fallback = be, sb
		}
	}
	if p.presence != nil {
		pr, name, err := p.presence()
		if err != nil {
			note("presence: no OS prompt (%v); confirmations use the %s", err, terminalPresenceName)
		} else {
			sel.Presence, sel.PresenceName = pr, name
		}
	}
	if p.counter != nil {
		c, err := p.counter()
		if err != nil {
			note("rollback counter: the %s counter is not available (%v); using the software counter", p.counterKind, err)
		} else {
			sel.Counter = &machineCounter{Counter: c, kind: p.counterKind, prev: sc}
		}
	}
	sel.Events = p.events
	sel.EnrollPIN = p.enrollPIN
	return sel
}

// machineCounter gives a platform counter its kind (recorded in vault
// headers) and makes it the successor of the soft counter: a vault still
// guarded by the soft counter (Plan 1, or made before hardware was
// available) is opened under it and rebased (hw.SuccessorCounter).
type machineCounter struct {
	hw.Counter
	kind string
	prev hw.Counter
}

func (m *machineCounter) CounterKind() string {
	if k, ok := m.Counter.(hw.KindedCounter); ok { // a counter family names its instance
		return k.CounterKind()
	}
	return m.kind
}
func (m *machineCounter) Previous() hw.Counter { return m.prev }

// ReadLegacy reads the Plan 1 per-vault counter through the soft counter
// (as winhw's DPAPI counter does): a Plan 1 vault is checked under the soft
// counter before its rebase anyway, so this only keeps the platform
// counters uniform.
func (m *machineCounter) ReadLegacy(vaultID []byte) (uint64, error) {
	if lc, ok := m.prev.(hw.LegacyCounter); ok {
		return lc.ReadLegacy(vaultID)
	}
	return 0, nil
}

// InUse: the inner counter's own answer (TPM NV: the user's index exists;
// DPAPI and Keychain, package storectr: the store exists). For any other
// counter, one at 0 is not set up: ErrHardwareGone.
func (m *machineCounter) InUse() (bool, error) {
	if p, ok := m.Counter.(hw.ProvisionedCounter); ok {
		return p.InUse()
	}
	v, err := m.Counter.Read()
	if err != nil {
		return false, err
	}
	if v == 0 {
		return false, fmt.Errorf("%w: the %s counter is not set up on this machine", hw.ErrHardwareGone, m.kind)
	}
	return true, nil
}

func (m *machineCounter) Provision() (hw.Counter, error) {
	if p, ok := m.Counter.(hw.ProvisionedCounter); ok {
		c, err := p.Provision()
		if err != nil {
			return nil, err
		}
		return &machineCounter{Counter: c, kind: m.kind, prev: m.prev}, nil
	}
	// A counter without its own setup: create its data durably (first
	// increment) before any vault file names it (ruling T11 I2), so that a crash
	// between a vault write and its increment is a catch-up (h == c+1),
	// never "counter gone".
	v, err := m.Counter.Read()
	if err != nil {
		return nil, err
	}
	if v == 0 {
		if _, err := m.Counter.Increment(); err != nil {
			return nil, fmt.Errorf("set up the %s counter: %w", m.kind, err)
		}
	}
	return m, nil
}

// ReplaceStore moves the inner counter's store aside
// (hw.ReplaceableCounter: the DPAPI and Keychain counters); counters
// without a replaceable store refuse.
func (m *machineCounter) ReplaceStore() (string, error) {
	if r, ok := m.Counter.(hw.ReplaceableCounter); ok {
		return r.ReplaceStore()
	}
	return "", fmt.Errorf("the %s counter cannot be replaced by coffer", m.kind)
}

// Bind binds an inner counter family (hw.BindableCounter) to the instance
// kind names, keeping the soft predecessor.
func (m *machineCounter) Bind(kind string) (hw.Counter, bool) {
	b, ok := m.Counter.(hw.BindableCounter)
	if !ok {
		return nil, false
	}
	c, ok := b.Bind(kind)
	if !ok {
		return nil, false
	}
	return &machineCounter{Counter: c, kind: m.kind, prev: m.prev}, true
}

// chain asks its presences in order: the first that can ask decides
// (approval, denial, lockout); hw.ErrUnavailable moves on to the next. If
// none can ask, the joined errors (all matching hw.ErrUnavailable) are
// returned. It does not implement hw.TerminalPresence even when its last
// link is the terminal prompt: its OS links work in a detached agent.
type chain []hw.Presence

func (c chain) Confirm(ctx context.Context, p hw.Prompt) error {
	var errs []error
	for _, pr := range c {
		err := pr.Confirm(ctx, p)
		if err == nil || !errors.Is(err, hw.ErrUnavailable) {
			return err
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return fmt.Errorf("%w: no presence configured", hw.ErrUnavailable)
	}
	return errors.Join(errs...)
}
