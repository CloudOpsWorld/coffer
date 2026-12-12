//go:build windows

package winhw

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw"
	"golang.org/x/sys/windows"
)

// Audit E-02: every SECURITY_STATUS coffer maps carries the code winerror.h
// gives its name (checked against x/sys, not against a second hand-typed
// list).
func TestStatusConstantsMatchXSys(t *testing.T) {
	for _, c := range []struct {
		name string
		got  secStatus
		want windows.Handle
	}{
		{"NTE_BAD_DATA", nteBadData, windows.NTE_BAD_DATA},
		{"NTE_BAD_FLAGS", nteBadFlags, windows.NTE_BAD_FLAGS},
		{"NTE_NO_KEY", nteNoKey, windows.NTE_NO_KEY},
		{"NTE_EXISTS", nteExists, windows.NTE_EXISTS},
		{"NTE_PERM", ntePerm, windows.NTE_PERM},
		{"NTE_NOT_FOUND", nteNotFound, windows.NTE_NOT_FOUND},
		{"NTE_BAD_KEYSET", nteBadKeyset, windows.NTE_BAD_KEYSET},
		{"NTE_PROVIDER_DLL_FAIL", nteProviderDLLFail, windows.NTE_PROVIDER_DLL_FAIL},
		{"NTE_PROV_DLL_NOT_FOUND", nteProvDLLNotFound, windows.NTE_PROV_DLL_NOT_FOUND},
		{"NTE_SILENT_CONTEXT", nteSilentContext, windows.NTE_SILENT_CONTEXT},
		{"NTE_INVALID_PARAMETER", nteInvalidParameter, windows.NTE_INVALID_PARAMETER},
		{"NTE_NOT_SUPPORTED", nteNotSupported, windows.NTE_NOT_SUPPORTED},
		{"NTE_INTERNAL_ERROR", nteInternalError, windows.NTE_INTERNAL_ERROR},
		{"NTE_DEVICE_NOT_READY", nteDeviceNotReady, windows.NTE_DEVICE_NOT_READY},
		{"NTE_DEVICE_NOT_FOUND", nteDeviceNotFound, windows.NTE_DEVICE_NOT_FOUND},
		{"NTE_USER_CANCELLED", nteUserCancelled, windows.NTE_USER_CANCELLED},
		{"NTE_PASSWORD_CHANGE_REQUIRED", ntePasswordChangeReq, windows.NTE_PASSWORD_CHANGE_REQUIRED},
		{"NTE_NOT_ACTIVE_CONSOLE", nteNotActiveConsole, windows.NTE_NOT_ACTIVE_CONSOLE},
		{"SCARD_W_CANCELLED_BY_USER", scardCancelledByUser, windows.SCARD_W_CANCELLED_BY_USER},
		{"TPM_20_E_ATTRIBUTES", tpm20Attributes, windows.TPM_20_E_ATTRIBUTES},
		{"TPM_E_DEFEND_LOCK_RUNNING", tpmDefendLockRunning, windows.TPM_E_DEFEND_LOCK_RUNNING},
		{"TPM_20_E_LOCKOUT", tpm20Lockout, windows.TPM_20_E_LOCKOUT},
	} {
		if uint32(c.got) != uint32(c.want) {
			t.Errorf("%s = 0x%08X, want 0x%08X", c.name, uint32(c.got), uint32(c.want))
		}
	}
	if uint32(hrCancelled) != 0x80070000|uint32(windows.ERROR_CANCELLED) {
		t.Errorf("HRESULT_FROM_WIN32(ERROR_CANCELLED) = 0x%08X", uint32(hrCancelled))
	}
}

// Audit E-03: hw.ErrUnavailable means "Windows Hello is not usable here"
// (and may lead to a passphrase-only vault, with consent: audit C-12). A
// coffer bug or a provider fault is a plain error.
func TestStatusUnavailableOnlyForNoHello(t *testing.T) {
	for _, st := range []secStatus{nteDeviceNotReady, nteDeviceNotFound, ntePasswordChangeReq,
		nteNotActiveConsole, nteProviderDLLFail, nteProvDLLNotFound, nteNotSupported} {
		if err := mapStatus("x", st, hw.ErrHardwareGone); !errors.Is(err, hw.ErrUnavailable) {
			t.Errorf("%v: %v, want ErrUnavailable", st, err)
		}
	}
	for _, st := range []secStatus{nteInternalError, nteSilentContext, nteBadFlags, nteInvalidParameter} {
		err := mapStatus("x", st, hw.ErrHardwareGone)
		if errors.Is(err, hw.ErrUnavailable) || errors.Is(err, hw.ErrDenied) || errors.Is(err, hw.ErrHardwareGone) {
			t.Errorf("%v: %v, want a plain error", st, err)
		}
		if !strings.Contains(err.Error(), st.Error()) {
			t.Errorf("%v: %v does not name the code", st, err)
		}
	}
	if err := mapStatus("x", ntePasswordChangeReq, nil); !strings.Contains(err.Error(), "PIN") {
		t.Errorf("PIN change: %v", err)
	}
	if err := mapStatus("x", nteNotActiveConsole, nil); !strings.Contains(err.Error(), "Remote Desktop") {
		t.Errorf("not the console: %v", err)
	}
}

// A provider that refuses the decryption's padding is not "no Hello": the
// device unlock fails (it must not be read as a reason to make vaults
// passphrase-only).
func TestDecryptPaddingRefusalIsNotUnavailable(t *testing.T) {
	for _, st := range []secStatus{nteNotSupported, nteBadFlags, nteInvalidParameter} {
		f := newFake()
		b := newHello(f.table(), VaultKeyPrefix)
		h, err := b.Enroll(vid(0x31))
		if err != nil {
			t.Fatal(err)
		}
		f.decErr = st
		_, err = b.Secret(h, hw.Prompt{})
		if err == nil || errors.Is(err, hw.ErrUnavailable) || !strings.Contains(err.Error(), "padding") ||
			!strings.Contains(err.Error(), st.Error()) {
			t.Fatalf("Secret with %v: %v", st, err)
		}
	}
}

// No owner window for the prompt is a fault, not "no Hello".
func TestNoOwnerWindowIsNotUnavailable(t *testing.T) {
	f := newFake()
	tb := f.table()
	b := newHello(tb, VaultKeyPrefix)
	h, err := b.Enroll(vid(0x32))
	if err != nil {
		t.Fatal(err)
	}
	tb.window = func() (uintptr, func(), error) { return 0, nil, errors.New("CreateWindowExW: no desktop heap") }
	if _, err := b.Secret(h, hw.Prompt{}); err == nil || errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("Secret without a window: %v", err)
	}
	if _, err := b.Enroll(vid(0x33)); err == nil || errors.Is(err, hw.ErrUnavailable) {
		t.Fatalf("Enroll without a window: %v", err)
	}
}
