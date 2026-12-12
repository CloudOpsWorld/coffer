//go:build windows

package tpm2

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows TPM Base Services (tbs.dll). The calls and parameters are the
// ones the Task 1 probe used against the real TPM; see
// https://learn.microsoft.com/windows/win32/api/tbs/.
var (
	tbsDLL                = windows.NewLazySystemDLL("tbs.dll")
	procTbsiContextCreate = tbsDLL.NewProc("Tbsi_Context_Create")
	procTbsipContextClose = tbsDLL.NewProc("Tbsip_Context_Close")
	procTbsipSubmitCmd    = tbsDLL.NewProc("Tbsip_Submit_Command")
)

const (
	tpmVersion20      = 2      // TBS_CONTEXT_PARAMS2.version = TPM_VERSION_20
	tbsIncludeTPM20   = 1 << 2 // TBS_CONTEXT_PARAMS2 includeTpm20
	tbsLocalityZero   = 0
	tbsPriorityNormal = 200

	tbsSuccess             = 0
	tbsEServiceNotRunning  = 0x80284008
	tbsETPMNotFound        = 0x8028400F
	tbsEServiceDisabled    = 0x80284010
	tbsEInsufficientBuffer = 0x80284005
)

type tbsContextParams2 struct {
	version uint32
	flags   uint32
}

type tbsTransport struct {
	mu     sync.Mutex
	h      uintptr
	closed bool
}

// OpenDevice opens a TBS context for TPM 2.0. No TPM, a disabled or stopped
// TBS service, or a missing tbs.dll is ErrNoTPM.
func OpenDevice() (Transport, error) {
	if err := tbsDLL.Load(); err != nil {
		return nil, fmt.Errorf("%w: tbs.dll: %v", ErrNoTPM, err)
	}
	if err := procTbsiContextCreate.Find(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTPM, err)
	}
	params := tbsContextParams2{version: tpmVersion20, flags: tbsIncludeTPM20}
	t := &tbsTransport{}
	r1, _, _ := procTbsiContextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&t.h)))
	switch uint32(r1) {
	case tbsSuccess:
		return t, nil
	case tbsETPMNotFound, tbsEServiceNotRunning, tbsEServiceDisabled:
		return nil, fmt.Errorf("%w: Tbsi_Context_Create 0x%08X", ErrNoTPM, uint32(r1))
	}
	return nil, fmt.Errorf("tpm2: Tbsi_Context_Create 0x%08X", uint32(r1))
}

// Send submits one command. TBS reports its own failures in the return
// value; a TPM failure (or TPM_E_COMMAND_BLOCKED) comes back in the
// response code and is decoded by the caller.
func (t *tbsTransport) Send(cmd []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errors.New("tpm2: TBS context closed")
	}
	if len(cmd) == 0 {
		return nil, errors.New("tpm2: empty command")
	}
	out := make([]byte, maxResponse)
	n := uint32(len(out))
	r1, _, _ := procTbsipSubmitCmd.Call(t.h, tbsLocalityZero, tbsPriorityNormal,
		uintptr(unsafe.Pointer(&cmd[0])), uintptr(len(cmd)),
		uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&n)))
	if r1 != tbsSuccess {
		if uint32(r1) == tbsEInsufficientBuffer {
			return nil, errors.New("tpm2: TPM response larger than the 4096-byte limit")
		}
		return nil, fmt.Errorf("tpm2: Tbsip_Submit_Command 0x%08X", uint32(r1))
	}
	if n > uint32(len(out)) {
		return nil, errors.New("tpm2: TBS reported an impossible response size")
	}
	return out[:n], nil
}

func (t *tbsTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if r1, _, _ := procTbsipContextClose.Call(t.h); r1 != tbsSuccess {
		return fmt.Errorf("tpm2: Tbsip_Context_Close 0x%08X", uint32(r1))
	}
	return nil
}
