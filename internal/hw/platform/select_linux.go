//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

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
// rollback counter at tpm2.CofferNVIndex (ruling R19) and the presence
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
		counterKind: "tpm-nv",
		counter: func() (hw.Counter, error) {
			if tpmErr != nil {
				return nil, tpmErr
			}
			return nvCounter{open: open}, nil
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
			p.notes = append(p.notes, "presence: no TPM presence PIN is enrolled, so without a fingerprint reader "+
				"confirmations use the "+terminalPresenceName)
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
		return links, name + ", else the " + terminalPresenceName, nil
	}
	return p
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

// nvCounter is the NV counter opened per operation. Read and Increment
// never define the index (linuxhw.OpenNVCounter: a vanished index is
// hw.ErrHardwareGone); Provision defines it (linuxhw.NewNVCounter), which
// the vault does only for a first setup or a rebase.
type nvCounter struct{ open tpmhw.Opener }

func (n nvCounter) with(provision bool, f func(hw.Counter) (uint64, error)) (uint64, error) {
	tp, release, err := n.open()
	if err != nil {
		return 0, fmt.Errorf("tpm: %w", err)
	}
	defer release()
	c := linuxhw.OpenNVCounter(tp, tpm2.CofferNVIndex)
	if provision {
		c = linuxhw.NewNVCounter(tp, tpm2.CofferNVIndex)
	}
	return f(c)
}

func (n nvCounter) Read() (uint64, error) {
	return n.with(false, func(c hw.Counter) (uint64, error) { return c.Read() })
}

func (n nvCounter) Increment() (uint64, error) {
	return n.with(false, func(c hw.Counter) (uint64, error) { return c.Increment() })
}

func (nvCounter) Strength() hw.Strength { return hw.StrengthHardware }

func (n nvCounter) InUse() (bool, error) {
	_, err := n.Read()
	if errors.Is(err, tpmhw.ErrCounterGone) {
		return false, nil
	}
	return err == nil, err
}

func (n nvCounter) Provision() error {
	_, err := n.with(true, func(c hw.Counter) (uint64, error) { return c.Read() })
	return err
}
