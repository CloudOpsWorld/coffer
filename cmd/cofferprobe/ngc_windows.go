//go:build realhw && windows

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ncryptDLL                 = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProv = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersisted = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procNCryptSetProperty     = ncryptDLL.NewProc("NCryptSetProperty")
	procNCryptGetProperty     = ncryptDLL.NewProc("NCryptGetProperty")
	procNCryptFinalizeKey     = ncryptDLL.NewProc("NCryptFinalizeKey")
	procNCryptSignHash        = ncryptDLL.NewProc("NCryptSignHash")
	procNCryptExportKey       = ncryptDLL.NewProc("NCryptExportKey")
	procNCryptDeleteKey       = ncryptDLL.NewProc("NCryptDeleteKey")
	procNCryptFreeObject      = ncryptDLL.NewProc("NCryptFreeObject")
	procNCryptOpenKey         = ncryptDLL.NewProc("NCryptOpenKey")
	procNCryptEnumKeys        = ncryptDLL.NewProc("NCryptEnumKeys")
	procNCryptFreeBuffer      = ncryptDLL.NewProc("NCryptFreeBuffer")

	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleWindow    = kernel32.NewProc("GetConsoleWindow")
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procGetForegroundWindow = user32.NewProc("GetForegroundWindow")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
)

const (
	msNGCKSP = "Microsoft Passport Key Storage Provider" // MS_NGC_KEY_STORAGE_PROVIDER

	ncryptAllowSigningFlag = 0x00000002
	ncryptSilentFlag       = 0x00000040
	bcryptPadPKCS1         = 0x00000002
	nteNoMoreItems         = 0x8009002A

	// probePrefix marks every NGC key the probe creates (component "domain"
	// of the <SID>//<domain>/<subdomain>/<name> key name).
	probePrefix = "coffer-probe-"

	// The fixed challenge signed twice; RSA PKCS#1 v1.5 must give the same
	// signature both times.
	probeChallenge = "coffer-probe fixed challenge v1"
)

type bcryptPKCS1PaddingInfo struct{ algID *uint16 }

func secStatus(r uintptr) string {
	s := uint32(r)
	names := map[uint32]string{
		0x00000000: "ERROR_SUCCESS", 0x80090009: "NTE_BAD_FLAGS", 0x8009000F: "NTE_EXISTS",
		0x80090016: "NTE_BAD_KEYSET", 0x80090020: "NTE_FAIL", 0x80090026: "NTE_INVALID_HANDLE",
		0x80090027: "NTE_INVALID_PARAMETER", 0x80090029: "NTE_NOT_SUPPORTED", 0x8009002A: "NTE_NO_MORE_ITEMS",
		0x8009002D: "NTE_DEVICE_NOT_READY", 0x80090030: "NTE_DEVICE_NOT_FOUND", 0x80090036: "NTE_USER_CANCELLED",
		0x80090035: "NTE_PASSWORD_CHANGE_REQUIRED", 0x8009003A: "NTE_NOT_FOUND",
		0x800704C7: "HRESULT_FROM_WIN32(ERROR_CANCELLED)", 0x80090011: "NTE_NOT_FOUND (keyset)",
	}
	if n, ok := names[s]; ok {
		return fmt.Sprintf("0x%08X %s", s, n)
	}
	return fmt.Sprintf("0x%08X", s)
}

func utf16z(s string) []uint16 { u, _ := windows.UTF16FromString(s); return u }

func setProp(h uintptr, name string, data []byte) uintptr {
	n := utf16z(name)
	var p unsafe.Pointer
	if len(data) > 0 {
		p = unsafe.Pointer(&data[0])
	}
	r, _, _ := procNCryptSetProperty.Call(h, uintptr(unsafe.Pointer(&n[0])), uintptr(p), uintptr(len(data)), 0)
	fmt.Printf("  NCryptSetProperty(%q, %d bytes) = %s\n", name, len(data), secStatus(r))
	return r
}

func setPropString(h uintptr, name, val string) uintptr {
	u := utf16z(val)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
	return setProp(h, name, b)
}

func dword(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// getProp reads a property and prints it (DWORDs as numbers, strings as text).
func getProp(h uintptr, what, name string) []byte {
	n := utf16z(name)
	out := make([]byte, 1024)
	var got uint32
	r, _, _ := procNCryptGetProperty.Call(h, uintptr(unsafe.Pointer(&n[0])), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&got)), ncryptSilentFlag)
	if r != 0 {
		fmt.Printf("  %s %q: %s\n", what, name, secStatus(r))
		return nil
	}
	v := out[:got]
	switch {
	case got == 4:
		fmt.Printf("  %s %q = 0x%08X (%d)\n", what, name, binary.LittleEndian.Uint32(v), binary.LittleEndian.Uint32(v))
	case got >= 2 && got%2 == 0 && v[got-1] == 0 && v[got-2] == 0:
		fmt.Printf("  %s %q = %q\n", what, name, windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&v[0])), got/2)))
	default:
		fmt.Printf("  %s %q = %d bytes % X\n", what, name, got, v[:min(int(got), 64)])
	}
	return v
}

// promptWindow picks the Hello prompt's parent. Under Windows Terminal,
// GetConsoleWindow returns a hidden pseudo-console window, so the default
// is the foreground window (the terminal the user just typed into).
func promptWindow(which string) uintptr {
	fg, _, _ := procGetForegroundWindow.Call()
	con, _, _ := procGetConsoleWindow.Call()
	vis := func(h uintptr) uintptr {
		if h == 0 {
			return 0
		}
		v, _, _ := procIsWindowVisible.Call(h)
		return v
	}
	fmt.Printf("  GetForegroundWindow = 0x%X (visible=%d), GetConsoleWindow = 0x%X (visible=%d), -hwnd=%s\n", fg, vis(fg), con, vis(con), which)
	if which == "console" && con != 0 {
		return con
	}
	if fg != 0 {
		return fg
	}
	return con
}

func probeNGC(o options) error {
	step("Windows Hello: open " + msNGCKSP)
	var prov uintptr
	name := utf16z(msNGCKSP)
	r, _, _ := procNCryptOpenStorageProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(&name[0])), 0)
	fmt.Printf("  NCryptOpenStorageProvider = %s\n", secStatus(r))
	if r != 0 {
		return errors.New("NGC provider not available")
	}
	undo.push("free NGC provider handle", func() { procNCryptFreeObject.Call(prov) })
	getProp(prov, "provider", "Impl Type")
	getProp(prov, "provider", "Version")
	getProp(prov, "provider", "Max Name Length")

	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("GetTokenUser: %w", err)
	}
	sid := u.User.Sid.String()
	if o.cleanup {
		return cleanupNGC(prov, sid)
	}

	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		return err
	}
	domain := probePrefix + hex.EncodeToString(rnd)
	// <SID>//<domain>/<subdomain>/<name>: the format KeePassWinHello uses
	// (undocumented by Microsoft; see the findings doc). Empty subdomain.
	keyName := sid + "//" + domain + "//" + domain
	step("NGC key create: " + keyName)
	kn := utf16z(keyName)
	alg := utf16z("RSA")
	var key uintptr
	r, _, _ = procNCryptCreatePersisted.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&alg[0])), uintptr(unsafe.Pointer(&kn[0])), 0, 0)
	fmt.Printf("  NCryptCreatePersistedKey = %s\n", secStatus(r))
	if r != 0 {
		return errors.New("create failed")
	}
	var inFlight atomic.Bool
	var finalized atomic.Bool
	// Cleanup: the key was created by this run (we hold its handle and its
	// name carries the random probe domain). Before finalize there is
	// nothing persisted, so freeing the handle is enough.
	removeKey := undo.push("delete NGC key "+domain, func() {
		if !finalized.Load() {
			if !inFlight.Load() {
				procNCryptFreeObject.Call(key)
			}
			return
		}
		deleteProbeKey(prov, key, &inFlight, keyName, domain)
	})
	defer removeKey()

	setProp(key, "Length", dword(2048))
	setProp(key, "Key Usage", dword(ncryptAllowSigningFlag))
	// Undocumented NGC property (KeePassWinHello): 1 = AUTH_MANDATORY.
	if setProp(key, "NgcCacheType", dword(1)) != 0 {
		setProp(key, "NgcCacheTypeProperty", dword(1))
	}
	hwnd := promptWindow(o.hwnd)
	fmt.Printf("  prompt parent HWND = 0x%X\n", hwnd)
	setProp(key, "HWND Handle", unsafe.Slice((*byte)(unsafe.Pointer(&hwnd)), unsafe.Sizeof(hwnd)))
	setPropString(key, "Use Context", "coffer: create probe key for cofferprobe")

	fmt.Println("  NCryptFinalizeKey: a Windows Hello prompt may appear now")
	start := time.Now()
	inFlight.Store(true)
	r, _, _ = procNCryptFinalizeKey.Call(key, 0)
	inFlight.Store(false)
	fmt.Printf("  NCryptFinalizeKey = %s (%v)\n", secStatus(r), time.Since(start).Round(time.Millisecond))
	if r != 0 {
		return errors.New("finalize failed")
	}
	finalized.Store(true)

	step("NGC key properties")
	for _, p := range []string{"Name", "Unique Name", "Algorithm Name", "Length", "Key Usage", "Export Policy",
		"Impl Type", "NgcCacheType", "NgcCacheTypeProperty", "PinCacheIsGestureRequired", "Key Type"} {
		getProp(key, "key", p)
	}

	pub, err := exportRSAPublic(key)
	if err != nil {
		return err
	}
	fmt.Printf("  public key: RSA %d bits, e=%d\n", pub.N.BitLen(), pub.E)

	step("sign the fixed challenge twice (RSA PKCS#1 v1.5, SHA-256)")
	digest := sha256.Sum256([]byte(probeChallenge))
	var sigs [][]byte
	for i := 1; i <= 2; i++ {
		setProp(key, "PinCacheIsGestureRequired", dword(1))
		setPropString(key, "Use Context", fmt.Sprintf("coffer: probe signature %d for cofferprobe", i))
		fmt.Printf("  sign %d at %s: a Windows Hello prompt may appear (note whether it does)\n", i, time.Now().Format("15:04:05.000"))
		start := time.Now()
		inFlight.Store(true)
		sig, r := signPKCS1(key, digest[:])
		inFlight.Store(false)
		fmt.Printf("  NCryptSignHash #%d = %s (%v), %d bytes\n", i, secStatus(r), time.Since(start).Round(time.Millisecond), len(sig))
		if r != 0 {
			return errors.New("sign failed")
		}
		verr := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
		fmt.Printf("  verify with exported public key: %v\n", errString(verr))
		sigs = append(sigs, sig)
	}
	fmt.Printf("  signatures identical (deterministic): %v\n", bytes.Equal(sigs[0], sigs[1]))
	fmt.Printf("  sha256(signature) = %x\n", sha256.Sum256(sigs[0]))
	return nil
}

func errString(err error) string {
	if err == nil {
		return "OK"
	}
	return err.Error()
}

func signPKCS1(key uintptr, digest []byte) ([]byte, uintptr) {
	alg := utf16z("SHA256")
	pad := bcryptPKCS1PaddingInfo{algID: &alg[0]}
	sig := make([]byte, 1024)
	var n uint32
	r, _, _ := procNCryptSignHash.Call(key, uintptr(unsafe.Pointer(&pad)), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), bcryptPadPKCS1)
	if r != 0 {
		return nil, r
	}
	return sig[:n], 0
}

// exportRSAPublic exports BCRYPT_RSAPUBLIC_BLOB and parses it.
func exportRSAPublic(key uintptr) (*rsa.PublicKey, error) {
	bt := utf16z("RSAPUBLICBLOB")
	out := make([]byte, 2048)
	var n uint32
	r, _, _ := procNCryptExportKey.Call(key, 0, uintptr(unsafe.Pointer(&bt[0])), 0, uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), 0)
	fmt.Printf("  NCryptExportKey(RSAPUBLICBLOB) = %s, %d bytes\n", secStatus(r), n)
	if r != 0 {
		return nil, errors.New("export failed")
	}
	b := out[:n]
	if len(b) < 24 || binary.LittleEndian.Uint32(b) != 0x31415352 { // BCRYPT_RSAPUBLIC_MAGIC "RSA1"
		return nil, errors.New("not an RSA public blob")
	}
	cbExp := int(binary.LittleEndian.Uint32(b[8:]))
	cbMod := int(binary.LittleEndian.Uint32(b[12:]))
	if 24+cbExp+cbMod > len(b) || cbExp > 8 {
		return nil, errors.New("bad RSA public blob")
	}
	e := new(big.Int).SetBytes(b[24 : 24+cbExp])
	return &rsa.PublicKey{N: new(big.Int).SetBytes(b[24+cbExp : 24+cbExp+cbMod]), E: int(e.Int64())}, nil
}

// deleteProbeKey deletes the probe's own key. Normally through the handle
// this run created; if that handle is busy (Ctrl-C during a Hello prompt) it
// reopens the key by its exact name. Either way the name must carry this
// run's probe domain.
func deleteProbeKey(prov, key uintptr, inFlight *atomic.Bool, keyName, domain string) {
	if !strings.Contains(keyName, "//"+domain+"/") || !strings.HasPrefix(domain, probePrefix) {
		fmt.Println("  refusing to delete: name does not carry the probe domain")
		return
	}
	h := key
	if inFlight.Load() {
		kn := utf16z(keyName)
		r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&kn[0])), 0, ncryptSilentFlag)
		if r != 0 {
			fmt.Printf("  NCryptOpenKey for delete = %s\n", secStatus(r))
			reportLeftover("NGC key " + keyName)
			return
		}
	}
	r, _, _ := procNCryptDeleteKey.Call(h, 0)
	fmt.Printf("  NCryptDeleteKey(%s) = %s\n", domain, secStatus(r))
	if r != 0 {
		reportLeftover("NGC key " + keyName)
	}
}

type ncryptKeyName struct {
	name       *uint16
	algID      *uint16
	legacySpec uint32
	flags      uint32
}

// cleanupNGC deletes leftover NGC keys of this user whose domain component
// starts with the probe prefix.
func cleanupNGC(prov uintptr, sid string) error {
	step("-cleanup: NGC keys named " + sid + "//" + probePrefix + "*")
	var state uintptr
	var victims []string
	for {
		var kn *ncryptKeyName
		r, _, _ := procNCryptEnumKeys.Call(prov, 0, uintptr(unsafe.Pointer(&kn)), uintptr(unsafe.Pointer(&state)), ncryptSilentFlag)
		if uint32(r) == nteNoMoreItems {
			break
		}
		if r != 0 {
			fmt.Printf("  NCryptEnumKeys = %s\n", secStatus(r))
			break
		}
		n := windows.UTF16PtrToString(kn.name)
		procNCryptFreeBuffer.Call(uintptr(unsafe.Pointer(kn)))
		if strings.HasPrefix(n, sid+"//"+probePrefix) {
			victims = append(victims, n)
		}
	}
	if state != 0 {
		procNCryptFreeBuffer.Call(state)
	}
	fmt.Printf("  %d probe key(s) found\n", len(victims))
	for _, n := range victims {
		var h uintptr
		kn := utf16z(n)
		r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&kn[0])), 0, ncryptSilentFlag)
		if r != 0 {
			fmt.Printf("  open %s = %s\n", n, secStatus(r))
			continue
		}
		r, _, _ = procNCryptDeleteKey.Call(h, 0)
		fmt.Printf("  delete %s = %s\n", n, secStatus(r))
		if r != 0 {
			reportLeftover("NGC key " + n)
		}
	}
	return nil
}
