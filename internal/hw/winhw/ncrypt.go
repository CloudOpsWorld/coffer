//go:build windows

package winhw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"coffer/internal/hw"
	"coffer/internal/secmem"
	"golang.org/x/sys/windows"
)

// handle is an NCRYPT_PROV_HANDLE or NCRYPT_KEY_HANDLE.
type handle uintptr

// secStatus is an NCrypt SECURITY_STATUS (an HRESULT).
type secStatus uint32

func (s secStatus) Error() string { return fmt.Sprintf("SECURITY_STATUS 0x%08X", uint32(s)) }

// SECURITY_STATUS values coffer maps, taken from x/sys (winerror.h) so a
// hand-typed code cannot drift from its name (audit E-02); the test checks
// each against x/sys.
const (
	nteBadData           = secStatus(windows.NTE_BAD_DATA)
	nteBadFlags          = secStatus(windows.NTE_BAD_FLAGS)
	nteNoKey             = secStatus(windows.NTE_NO_KEY)
	nteExists            = secStatus(windows.NTE_EXISTS)
	ntePerm              = secStatus(windows.NTE_PERM)
	nteNotFound          = secStatus(windows.NTE_NOT_FOUND)
	nteBadKeyset         = secStatus(windows.NTE_BAD_KEYSET)
	nteProviderDLLFail   = secStatus(windows.NTE_PROVIDER_DLL_FAIL)
	nteProvDLLNotFound   = secStatus(windows.NTE_PROV_DLL_NOT_FOUND)
	nteSilentContext     = secStatus(windows.NTE_SILENT_CONTEXT)
	nteInvalidParameter  = secStatus(windows.NTE_INVALID_PARAMETER)
	nteNotSupported      = secStatus(windows.NTE_NOT_SUPPORTED)
	nteInternalError     = secStatus(windows.NTE_INTERNAL_ERROR)
	nteDeviceNotReady    = secStatus(windows.NTE_DEVICE_NOT_READY)
	nteDeviceNotFound    = secStatus(windows.NTE_DEVICE_NOT_FOUND)
	nteUserCancelled     = secStatus(windows.NTE_USER_CANCELLED)
	ntePasswordChangeReq = secStatus(windows.NTE_PASSWORD_CHANGE_REQUIRED)
	nteNotActiveConsole  = secStatus(windows.NTE_NOT_ACTIVE_CONSOLE)
	hrCancelled          = secStatus(0x80070000 | uint32(windows.ERROR_CANCELLED)) // HRESULT_FROM_WIN32
	scardCancelledByUser = secStatus(windows.SCARD_W_CANCELLED_BY_USER)
	tpm20Attributes      = secStatus(windows.TPM_20_E_ATTRIBUTES) // see mapStatus
	tpmDefendLockRunning = secStatus(windows.TPM_E_DEFEND_LOCK_RUNNING)
	tpm20Lockout         = secStatus(windows.TPM_20_E_LOCKOUT)
)

const (
	ncryptAllowDecrypt    = 0x00000001 // NCRYPT_ALLOW_DECRYPT_FLAG
	ncryptAllowSigning    = 0x00000002 // NCRYPT_ALLOW_SIGNING_FLAG
	ncryptAllowKeyImport  = 0x00000008 // NCRYPT_ALLOW_KEY_IMPORT_FLAG
	ncryptSilentFlag      = 0x00000040 // NCRYPT_SILENT_FLAG
	ncryptPadPKCS1        = 0x00000002 // NCRYPT_PAD_PKCS1_FLAG
	ncryptPadOAEP         = 0x00000004 // NCRYPT_PAD_OAEP_FLAG
	bcryptRSAPublicMagic  = 0x31415352 // BCRYPT_RSAPUBLIC_MAGIC ("RSA1")
	bcryptRSAPublicBlob   = "RSAPUBLICBLOB"
	ncryptImplHardware    = 0x00000001 // NCRYPT_IMPL_HARDWARE_FLAG
	ngcCacheAuthMandatory = 1          // NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG
	maxPropertyBytes      = 64 << 10   // coffer's cap on a property read
	msNGCKSP              = "Microsoft Passport Key Storage Provider"
	propLength            = "Length"
	propKeyUsage          = "Key Usage"
	propNgcCacheType      = "NgcCacheType"
	propHWND              = "HWND Handle"
	propUseContext        = "Use Context"
	propGestureRequired   = "PinCacheIsGestureRequired"
	propName              = "Name"
	propImplType          = "Impl Type"
	rsaBits               = 2048
	rsaModLen             = rsaBits / 8 // ciphertext length
	maxDecryptOut         = 512         // decrypt output buffer
	maxPromptUTF16        = 256
	tpmVersion20          = 2 // TPM_VERSION_20 (TPM_DEVICE_INFO.tpmVersion)
)

// mapStatus turns an NCrypt failure of op into coffer's error vocabulary.
// hw.ErrUnavailable is kept for "Windows Hello is not usable on this
// machine now", because the CLI may offer a passphrase-only vault for it
// (with consent, audit C-12); a coffer bug or a provider fault is a plain
// error that names the code (audit E-03):
//
//   - the user cancelled the Hello prompt: hw.ErrDenied;
//   - TPM_20_E_ATTRIBUTES (0x80280082): a hardware/key fault, not a
//     refusal. The Task 1 spike first read it as "prompt not answered", but
//     the controller's realhw run got it at once from NCryptSignHash on a
//     freshly created NGC key: signing with NGC keys does not work on that
//     machine (the reason the backend decrypts instead, ruling R17
//     amended). It is reported as a plain error with the code;
//   - the key does not exist: gone (hw.ErrHardwareGone for the device key,
//     hw.ErrUnavailable for the presence key);
//   - TPM dictionary-attack lockout: *hw.LockoutError;
//   - no usable Windows Hello: the provider is missing or failed to load,
//     the device is not ready or not found, the operation is not supported,
//     the PIN must be changed first, or the session is not the console
//     (Remote Desktop): hw.ErrUnavailable;
//   - NTE_SILENT_CONTEXT: a plain error. The provider wanted UI on a handle
//     or call coffer marked silent; every handle that decrypts or finalizes
//     is opened without NCRYPT_SILENT_FLAG (TestDecryptingHandlesNotSilent),
//     so this can only be a coffer bug, never a reason to fall back;
//   - anything else (NTE_INTERNAL_ERROR included): a plain error.
func mapStatus(op string, err error, gone error) error {
	var st secStatus
	if !errors.As(err, &st) {
		return fmt.Errorf("winhw: %s: %w", op, err)
	}
	switch st {
	case nteUserCancelled, hrCancelled, scardCancelledByUser:
		return fmt.Errorf("%w: Windows Hello prompt cancelled (%s: %v)", hw.ErrDenied, op, st)
	case tpm20Attributes:
		return fmt.Errorf("winhw: %s: the TPM refused the Windows Hello key's attributes (TPM_20_E_ATTRIBUTES): %w", op, st)
	case nteBadKeyset, nteNotFound, nteNoKey:
		return fmt.Errorf("%w (%s: %v)", gone, op, st)
	case tpm20Lockout, tpmDefendLockRunning:
		return fmt.Errorf("winhw: %s: %v: %w", op, st, &hw.LockoutError{})
	case nteSilentContext:
		return fmt.Errorf("winhw: %s: Windows Hello refused to prompt in a silent context; this is a coffer bug, please report it: %w", op, st)
	case ntePasswordChangeReq:
		return fmt.Errorf("%w: Windows Hello is not usable until the Windows Hello PIN is changed (%s: %v)", hw.ErrUnavailable, op, st)
	case nteNotActiveConsole:
		return fmt.Errorf("%w: Windows Hello is not usable from a Remote Desktop session (%s: %v)", hw.ErrUnavailable, op, st)
	case nteDeviceNotReady, nteDeviceNotFound, nteNotSupported, nteProviderDLLFail, nteProvDLLNotFound:
		return fmt.Errorf("%w: Windows Hello is not usable (%s: %v)", hw.ErrUnavailable, op, st)
	}
	return fmt.Errorf("winhw: %s: %w", op, st)
}

// mapDecrypt is mapStatus for NCryptDecrypt: a provider that refuses the
// padding (NTE_NOT_SUPPORTED, NTE_BAD_FLAGS, NTE_INVALID_PARAMETER) has a
// working Windows Hello, so the refusal is a plain error, not
// hw.ErrUnavailable (audit E-03; the padding question is open, see
// usePadding).
func mapDecrypt(op string, pad padding, err error, gone error) error {
	var st secStatus
	if errors.As(err, &st) && (st == nteNotSupported || st == nteBadFlags || st == nteInvalidParameter) {
		return fmt.Errorf("winhw: %s: the Windows Hello key storage provider refused the decryption (padding %s): %w", op, pad, st)
	}
	return mapStatus(op, err, gone)
}

// ncrypt is the table of NCrypt (and helper) calls the backends make. Unit
// tests replace it with a fake; realNCrypt calls ncrypt.dll.
type ncrypt struct {
	openProvider func() (handle, error)
	createKey    func(prov handle, name string) (handle, error) // RSA, persisted, no overwrite
	// openKey opens a persisted key; silent adds NCRYPT_SILENT_FLAG. Only
	// handles used for metadata reads and deletes are opened silently: a
	// handle that will decrypt is opened with flags 0 (as KeePassWinHello's
	// PromptToDecrypt does; whether a silent open's context carries over to
	// NCryptDecrypt is undocumented). Opening never prompts; the gesture is
	// forced by PinCacheIsGestureRequired before each decryption.
	openKey     func(prov handle, name string, silent bool) (handle, error)
	setProperty func(h handle, name string, val []byte) error
	getProperty func(h handle, name string) ([]byte, error) // silent
	finalize    func(key handle) error
	// exportPublic returns the key's BCRYPT_RSAPUBLIC_BLOB
	// (NCryptExportKey with NCRYPT_SILENT_FLAG: it must not prompt).
	exportPublic func(key handle) ([]byte, error)
	// decrypt is NCryptDecrypt of an RSA ciphertext with padding pad (a
	// Windows Hello prompt). The result is the caller's to wipe.
	decrypt   func(key handle, ct []byte, pad padding) ([]byte, error)
	deleteKey func(key handle) error // frees key on success only
	free      func(h handle)
	userSID   func() (string, error)
	tpm20     func() bool
	// window returns the prompt's parent HWND and a release func.
	window func() (uintptr, func(), error)
}

var (
	ncryptDLL           = windows.NewLazySystemDLL("ncrypt.dll")
	procOpenProvider    = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procCreatePersisted = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procOpenKey         = ncryptDLL.NewProc("NCryptOpenKey")
	procSetProperty     = ncryptDLL.NewProc("NCryptSetProperty")
	procGetProperty     = ncryptDLL.NewProc("NCryptGetProperty")
	procFinalizeKey     = ncryptDLL.NewProc("NCryptFinalizeKey")
	procExportKey       = ncryptDLL.NewProc("NCryptExportKey")
	procDecrypt         = ncryptDLL.NewProc("NCryptDecrypt")
	procDeleteKey       = ncryptDLL.NewProc("NCryptDeleteKey")
	procFreeObject      = ncryptDLL.NewProc("NCryptFreeObject")

	tbsDLL                = windows.NewLazySystemDLL("tbs.dll")
	procTbsiGetDeviceInfo = tbsDLL.NewProc("Tbsi_GetDeviceInfo")
)

// status converts a SECURITY_STATUS return to an error (nil on success).
// A missing DLL or export makes Call panic; callProc turns that into an
// error instead.
func status(r uintptr) error {
	if uint32(r) == 0 {
		return nil
	}
	return secStatus(uint32(r))
}

// callProc must keep //go:uintptrescapes: call sites convert pointers with
// uintptr(unsafe.Pointer(...)) inside the argument list, and the directive
// keeps those objects alive and unmoved until the syscall returns. Never
// build the uintptr in a separate statement before calling callProc.
//
//go:uintptrescapes
func callProc(p *windows.LazyProc, args ...uintptr) (r uintptr, err error) {
	if e := p.Find(); e != nil {
		return 0, fmt.Errorf("%w: %v", hw.ErrUnavailable, e)
	}
	r, _, _ = p.Call(args...)
	return r, status(r)
}

func utf16z(s string) (*uint16, error) { return windows.UTF16PtrFromString(s) }

var realNCrypt = &ncrypt{
	openProvider: func() (handle, error) {
		n, err := utf16z(msNGCKSP)
		if err != nil {
			return 0, err
		}
		var h handle
		_, err = callProc(procOpenProvider, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), 0)
		return h, err
	},
	createKey: func(prov handle, name string) (handle, error) {
		n, err := utf16z(name)
		if err != nil {
			return 0, err
		}
		alg, _ := utf16z("RSA")
		var h handle
		_, err = callProc(procCreatePersisted, uintptr(prov), uintptr(unsafe.Pointer(&h)),
			uintptr(unsafe.Pointer(alg)), uintptr(unsafe.Pointer(n)), 0, 0)
		return h, err
	},
	openKey: func(prov handle, name string, silent bool) (handle, error) {
		n, err := utf16z(name)
		if err != nil {
			return 0, err
		}
		var flags uintptr
		if silent {
			flags = ncryptSilentFlag
		}
		var h handle
		_, err = callProc(procOpenKey, uintptr(prov), uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), 0, flags)
		return h, err
	},
	setProperty: func(h handle, name string, val []byte) error {
		n, err := utf16z(name)
		if err != nil {
			return err
		}
		var p unsafe.Pointer
		if len(val) > 0 {
			p = unsafe.Pointer(&val[0])
		}
		_, err = callProc(procSetProperty, uintptr(h), uintptr(unsafe.Pointer(n)), uintptr(p), uintptr(len(val)), 0)
		return err
	},
	getProperty: func(h handle, name string) ([]byte, error) {
		n, err := utf16z(name)
		if err != nil {
			return nil, err
		}
		var size uint32
		if _, err := callProc(procGetProperty, uintptr(h), uintptr(unsafe.Pointer(n)), 0, 0, uintptr(unsafe.Pointer(&size)), ncryptSilentFlag); err != nil {
			return nil, err
		}
		if size == 0 {
			return nil, nil
		}
		if size > maxPropertyBytes {
			return nil, fmt.Errorf("winhw: property %q is %d bytes (limit %d)", name, size, maxPropertyBytes)
		}
		out := make([]byte, size)
		var got uint32
		if _, err := callProc(procGetProperty, uintptr(h), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&got)), ncryptSilentFlag); err != nil {
			return nil, err
		}
		if got > size {
			return nil, fmt.Errorf("winhw: property %q: provider reported %d bytes for a %d-byte buffer", name, got, size)
		}
		return out[:got], nil
	},
	finalize: func(key handle) error {
		_, err := callProc(procFinalizeKey, uintptr(key), 0)
		return err
	},
	exportPublic: func(key handle) ([]byte, error) {
		bt, _ := utf16z(bcryptRSAPublicBlob)
		var size uint32
		if _, err := callProc(procExportKey, uintptr(key), 0, uintptr(unsafe.Pointer(bt)), 0, 0, 0, uintptr(unsafe.Pointer(&size)), ncryptSilentFlag); err != nil {
			return nil, err
		}
		if size == 0 || size > maxPropertyBytes {
			return nil, fmt.Errorf("winhw: public key blob is %d bytes (limit %d)", size, maxPropertyBytes)
		}
		out := make([]byte, size)
		var got uint32
		if _, err := callProc(procExportKey, uintptr(key), 0, uintptr(unsafe.Pointer(bt)), 0,
			uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&got)), ncryptSilentFlag); err != nil {
			return nil, err
		}
		if got > size {
			return nil, fmt.Errorf("winhw: NCryptExportKey reported %d bytes for a %d-byte buffer", got, size)
		}
		return out[:got], nil
	},
	decrypt: func(key handle, ct []byte, pad padding) ([]byte, error) {
		if len(ct) == 0 {
			return nil, errors.New("winhw: empty ciphertext")
		}
		// BCRYPT_OAEP_PADDING_INFO {pszAlgId, pbLabel, cbLabel}; no label.
		alg, _ := utf16z("SHA256")
		oaep := struct {
			algID   *uint16
			label   *byte
			cbLabel uint32
		}{algID: alg}
		var info unsafe.Pointer
		var flags uintptr
		switch pad {
		case padOAEPSHA256:
			info, flags = unsafe.Pointer(&oaep), ncryptPadOAEP
		case padPKCS1v15:
			flags = ncryptPadPKCS1 // pPaddingInfo unused (Microsoft Learn, NCryptDecrypt)
		default:
			return nil, fmt.Errorf("winhw: unknown padding %d", pad)
		}
		out := make([]byte, maxDecryptOut)
		var n uint32
		_, err := callProc(procDecrypt, uintptr(key), uintptr(unsafe.Pointer(&ct[0])), uintptr(len(ct)), uintptr(info),
			uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), flags)
		runtime.KeepAlive(&oaep)
		runtime.KeepAlive(alg)
		runtime.KeepAlive(ct)
		if err != nil {
			secmem.Wipe(out)
			return nil, err
		}
		if int(n) > len(out) {
			secmem.Wipe(out)
			return nil, fmt.Errorf("winhw: NCryptDecrypt reported %d bytes for a %d-byte buffer", n, len(out))
		}
		res := bytes.Clone(out[:n])
		secmem.Wipe(out)
		return res, nil
	},
	deleteKey: func(key handle) error {
		_, err := callProc(procDeleteKey, uintptr(key), 0)
		return err
	},
	free: func(h handle) {
		if h != 0 {
			callProc(procFreeObject, uintptr(h))
		}
	},
	userSID: func() (string, error) {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return "", fmt.Errorf("winhw: GetTokenUser: %w", err)
		}
		return u.User.Sid.String(), nil
	},
	tpm20: func() bool {
		// TPM_DEVICE_INFO {structVersion, tpmVersion, tpmInterfaceType,
		// tpmImpRevision}; Tbsi_GetDeviceInfo needs no privilege.
		var info [4]uint32
		r, err := callProc(procTbsiGetDeviceInfo, unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info[0])))
		return err == nil && r == 0 && info[1] == tpmVersion20
	},
	window: ownerWindowForPrompt,
}

func dword(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// utf16Bytes is s as a NUL-terminated UTF-16LE byte string (an NCrypt
// string property value).
func utf16Bytes(s string) []byte {
	u, err := windows.UTF16FromString(s)
	if err != nil { // s has a NUL: never true for coffer's cleaned text
		u = []uint16{0}
	}
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// fromUTF16Bytes decodes a NUL-terminated UTF-16LE property value.
func fromUTF16Bytes(b []byte) (string, bool) {
	if len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	for _, c := range u {
		if c == 0 {
			return "", false
		}
	}
	return windows.UTF16ToString(u), true
}
