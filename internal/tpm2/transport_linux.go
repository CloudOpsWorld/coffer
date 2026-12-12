//go:build linux

package tpm2

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// devicePath is the kernel's TPM 2.0 resource manager: it virtualizes
// object and session handles per open file and flushes them on close, so
// coffer never shares TPM state with other programs. The raw /dev/tpm0 is
// deliberately not used.
const devicePath = "/dev/tpmrm0"

type deviceTransport struct{ f *os.File }

// OpenDevice opens /dev/tpmrm0. A missing device is ErrNoTPM; permission
// denied (user not in the tss group) is reported as such.
func OpenDevice() (Transport, error) {
	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %s does not exist", ErrNoTPM, devicePath)
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("tpm2: %s: permission denied (is the user in the tss group?): %w", devicePath, err)
	case err != nil:
		return nil, fmt.Errorf("tpm2: open %s: %w", devicePath, err)
	}
	return &deviceTransport{f: f}, nil
}

// Send writes one command and reads its response. The kernel delivers the
// whole response in one read.
func (d *deviceTransport) Send(cmd []byte) ([]byte, error) {
	if n, err := d.f.Write(cmd); err != nil {
		return nil, fmt.Errorf("tpm2: write %s: %w", devicePath, err)
	} else if n != len(cmd) {
		return nil, fmt.Errorf("tpm2: short write to %s (%d of %d)", devicePath, n, len(cmd))
	}
	out := make([]byte, maxResponse)
	n, err := d.f.Read(out)
	if err != nil {
		return nil, fmt.Errorf("tpm2: read %s: %w", devicePath, err)
	}
	return out[:n], nil
}

func (d *deviceTransport) Close() error { return d.f.Close() }
