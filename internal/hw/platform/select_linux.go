//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/hw"
	"coffer/internal/hw/linuxhw"
	"coffer/internal/hw/soft"
	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

// TSSHint is the one-time setup hint when /dev/tpmrm0 is not accessible
// (spec §6.7).
const TSSHint = "the TPM (/dev/tpmrm0) is not accessible to you: add yourself to group tss " +
	"(sudo usermod -aG tss $USER, then log out and in again) to protect the vault with the TPM"

// pinFile is tpmhw's presence-PIN handle file in the data directory.
const pinFile = "presence-pin.tpm2"

// Select returns the Linux selection for data directory dir: if
// /dev/tpmrm0 opens, the TPM sealed device secret (tpm2-linux), the NV
// rollback counter (one NV index per user, see nvCounter) and the presence
// chain fingerprint (fprintd) → TPM PIN (pinentry) → terminal prompt;
// logind lock and sleep events in any case. A TPM that is present but not
// accessible gives Hint (group tss).
func Select(dir string) hw.Selection { return SelectTPM(dir, tpmhw.OpenDevice) }

// SelectTPM is Select with the TPM reached through open (test hooks point
// it at an swtpm socket). Every TPM operation opens and releases its own
// connection, so the selection holds nothing open.
func SelectTPM(dir string, open tpmhw.Opener) hw.Selection { return choose(dir, linuxProbe(dir, open)) }

func linuxProbe(dir string, open tpmhw.Opener) probe {
	tpmErr := func() error {
		_, release, err := open()
		if err != nil {
			return err
		}
		release()
		return nil
	}()
	p := probe{
		backendName: "the TPM",
		backend: func() (hw.Backend, error) {
			if tpmErr != nil {
				return nil, tpmErr
			}
			return tpmhw.NewDevice(linuxhw.BackendName, open), nil
		},
		hint: func(err error) string {
			if errors.Is(err, fs.ErrPermission) {
				return TSSHint
			}
			return ""
		},
		counterKind: nvFamily,
		counter: func() (hw.Counter, error) {
			if tpmErr != nil {
				return nil, tpmErr
			}
			return nvCounter{open: open, uid: strconv.Itoa(os.Getuid())}, nil
		},
		events: func() (hw.Events, func(), error) {
			sys, err := dbus.SystemBus()
			if err != nil {
				return nil, nil, err
			}
			ch, err := linuxhw.LockEvents(sys)
			if err != nil {
				sys.Close()
				return nil, nil, err
			}
			return ch, func() { sys.Close() }, nil
		},
	}
	if tpmErr == nil {
		if _, err := os.Stat(filepath.Join(dir, pinFile)); err != nil {
			p.notes = append(p.notes, "presence: no TPM presence PIN is enrolled (`coffer device pin`), so without "+
				"an enrolled fingerprint confirmations use the "+terminalPresenceName)
		}
		p.enrollPIN = func(pin []byte) error {
			return tpmhw.NewPINPresence(open, dir, linuxhw.PinentryAsk).EnrollPIN(pin)
		}
	}
	p.presence = func() (hw.Presence, string, error) {
		links := chain{fprintdPresence{}}
		name := "fingerprint (fprintd)"
		if tpmErr == nil {
			links = append(links, tpmhw.NewPINPresence(open, dir, linuxhw.PinentryAsk))
			name += ", else the TPM-checked PIN (pinentry)"
		}
		links = append(links, soft.NewPresence(false))
		lc := linuxChain{chain: links, pinPath: filepath.Join(dir, pinFile), tpm: tpmErr == nil, fingers: fprintdHasFinger}
		return lc, name + ", else the " + terminalPresenceName, nil
	}
	return p
}

// linuxChain is the Linux presence chain. It needs the agent's terminal
// (hw.TerminalPresence: no auto-started detached agent) unless it has a
// usable method (controller ruling): an enrolled TPM presence PIN, or an
// fprintd device with an enrolled finger (ListEnrolledFingers).
type linuxChain struct {
	chain
	pinPath string
	tpm     bool
	fingers func() bool
}

func (c linuxChain) NeedsTerminal() bool {
	if c.tpm {
		if _, err := os.Stat(c.pinPath); err == nil {
			return false
		}
	}
	return !c.fingers()
}

// fprintdName is fprintd's well-known D-Bus name.
const fprintdName = "net.reactivated.Fprint"

// fprintdHasFinger reports whether fprintd's default device has a finger
// enrolled for this user (GetDefaultDevice, then ListEnrolledFingers("")
// = the caller; may bus-activate fprintd; no scan is started).
func fprintdHasFinger() bool {
	sys, err := dbus.SystemBus()
	if err != nil {
		return false
	}
	defer sys.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, err := sys.CallContext(ctx, fprintdName, "/net/reactivated/Fprint/Manager", "net.reactivated.Fprint.Manager",
		"GetDefaultDevice")
	if err != nil || len(body) != 1 {
		return false
	}
	dev, ok := body[0].(dbus.ObjectPath)
	if !ok {
		return false
	}
	body, err = sys.CallContext(ctx, fprintdName, string(dev), "net.reactivated.Fprint.Device", "ListEnrolledFingers", "")
	if err != nil || len(body) != 1 {
		return false
	}
	fingers, _ := body[0].([]string)
	return len(fingers) > 0
}

// fprintdPresence connects to the system bus for each confirmation, so the
// selection holds no connection.
type fprintdPresence struct{}

func (fprintdPresence) Confirm(ctx context.Context, p hw.Prompt) error {
	sys, err := dbus.SystemBus()
	if err != nil {
		return fmt.Errorf("%w: fprintd: system bus: %v", hw.ErrUnavailable, err)
	}
	defer sys.Close()
	return linuxhw.NewFprintdPresence(sys).Confirm(ctx, p)
}

// nvFamily is the NV counter kind prefix; an instance's kind names its
// index ("tpm-nv:0x01ac1234").
const nvFamily = "tpm-nv"

func nvKind(idx tpm2.Handle) string { return fmt.Sprintf("%s:0x%08x", nvFamily, uint32(idx)) }

// nvCounter is the NV counter family of user uid, opened per operation
// (controller ruling: one index per user in 0x01AC0000-0x01AC0FFF,
// superseding R19's single index). Unbound (idx 0) it is the family: not
// in use (ErrHardwareGone) until Provision picks the first free index from
// the user's start slot (tpmhw.ProvisionNVCounter). Bound, it uses exactly
// the index a vault header names: Read and Increment never define it (a
// vanished index is hw.ErrHardwareGone).
type nvCounter struct {
	open tpmhw.Opener
	uid  string
	idx  tpm2.Handle
}

func (n nvCounter) CounterKind() string {
	if n.idx == 0 {
		return nvFamily
	}
	return nvKind(n.idx)
}

// Bind returns the instance kind names (an index in coffer's block).
func (n nvCounter) Bind(kind string) (hw.Counter, bool) {
	hex, ok := strings.CutPrefix(kind, nvFamily+":0x")
	if !ok || len(hex) != 8 {
		return nil, false
	}
	v, err := strconv.ParseUint(hex, 16, 32)
	if err != nil || !tpmhw.InNVRange(tpm2.Handle(v)) || nvKind(tpm2.Handle(v)) != kind {
		return nil, false
	}
	return nvCounter{open: n.open, uid: n.uid, idx: tpm2.Handle(v)}, true
}

func (n nvCounter) with(f func(hw.Counter) (uint64, error)) (uint64, error) {
	if n.idx == 0 {
		return 0, fmt.Errorf("%w: no TPM NV counter is set up for this vault yet", hw.ErrHardwareGone)
	}
	tp, release, err := n.open()
	if err != nil {
		return 0, fmt.Errorf("tpm: %w", err)
	}
	defer release()
	return f(linuxhw.OpenNVCounter(tp, n.idx))
}

func (n nvCounter) Read() (uint64, error) {
	return n.with(func(c hw.Counter) (uint64, error) { return c.Read() })
}

func (n nvCounter) Increment() (uint64, error) {
	return n.with(func(c hw.Counter) (uint64, error) { return c.Increment() })
}

func (nvCounter) Strength() hw.Strength { return hw.StrengthHardware }

// InUse: a missing index (or the unbound family) is ErrHardwareGone, never
// "not in use": the vault then refuses a tpm-nv file and offers a soft
// file only an explicit rebase.
func (n nvCounter) InUse() (bool, error) {
	v, err := n.Read()
	return err == nil && v > 0, err
}

// Provision defines a new index for this user (first free from the user's
// start slot; occupied ones are skipped) and returns the counter bound to
// it.
func (n nvCounter) Provision() (hw.Counter, error) {
	tp, release, err := n.open()
	if err != nil {
		return nil, fmt.Errorf("tpm: %w", err)
	}
	defer release()
	idx, err := tpmhw.ProvisionNVCounter(tp, n.uid)
	if err != nil {
		return nil, err
	}
	return nvCounter{open: n.open, uid: n.uid, idx: idx}, nil
}
