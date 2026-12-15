//go:build windows

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// appExeName is the desktop app's executable name.
const appExeName = "coffer-desktop.exe"

// verifyApp is the app identity check of desktop spec §10.8 (ruling P2-4):
// exe is coffer-desktop.exe in the agent's own folder (final paths,
// case-insensitive); that folder and both executables can be changed by
// administrators only; and both executables carry a valid Authenticode
// signature by the same leaf certificate. A development build (unsigned,
// or not installed beside the agent) fails it.
func verifyApp(exe string) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("agent executable: %w", err)
	}
	if self, err = finalPath(self); err != nil {
		return fmt.Errorf("agent executable: %w", err)
	}
	peer, err := finalPath(exe)
	if err != nil {
		return fmt.Errorf("app executable: %w", err)
	}
	if !strings.EqualFold(filepath.Base(peer), appExeName) {
		return fmt.Errorf("%s is not %s", filepath.Base(peer), appExeName)
	}
	dir := filepath.Dir(self)
	if !strings.EqualFold(filepath.Dir(peer), dir) {
		return fmt.Errorf("%s is not in the agent's folder %s", appExeName, dir)
	}
	for _, p := range []string{dir, self, peer} {
		if err := adminOnly(p); err != nil {
			return err
		}
	}
	want, err := leafSigner(self)
	if err != nil {
		return fmt.Errorf("the agent is not signed: %w", err)
	}
	got, err := leafSigner(peer)
	if err != nil {
		return fmt.Errorf("%s is not signed: %w", appExeName, err)
	}
	if !bytes.Equal(want, got) {
		return fmt.Errorf("%s is not signed by the agent's signer", appExeName)
	}
	return nil
}

// finalPath resolves links and junctions: the path of the file itself.
func finalPath(p string) (string, error) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("path too long")
	}
	s := windows.UTF16ToString(buf[:n])
	if strings.HasPrefix(s, `\\?\UNC\`) {
		return "", errors.New("on a network share")
	}
	return strings.TrimPrefix(s, `\\?\`), nil
}

// Well-known SIDs that may hold write access to the install folder.
var adminSIDs = map[string]bool{
	"S-1-5-32-544": true, // BUILTIN\Administrators
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // TrustedInstaller
}

const creatorOwnerSID = "S-1-3-0"

// fileDeleteChild is FILE_DELETE_CHILD (winnt.h), absent from x/sys.
const fileDeleteChild = 0x40

// writeMask is every access right that lets its holder change a file, a
// folder's entries, or their security.
const writeMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// adminOnly checks that only administrators (Administrators, SYSTEM,
// TrustedInstaller) own path and hold write access to it in its DACL;
// CREATOR OWNER may appear only as an inherit-only entry. Deny entries
// are ignored (they never grant); any other entry type fails closed.
func adminOnly(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: security: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !adminSIDs[owner.String()] {
		return fmt.Errorf("%s is not owned by administrators", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%s has no access list", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: access entry %d: %w", path, i, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("%s: unexpected access entry type %d", path, ace.Header.AceType)
		}
		if ace.Mask&writeMask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if adminSIDs[sid] || sid == creatorOwnerSID && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		return fmt.Errorf("%s can be changed by %s, not only by administrators", path, sid)
	}
	return nil
}

var (
	modWintrust                = windows.NewLazySystemDLL("wintrust.dll")
	procProvDataFromStateData  = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procGetProvSignerFromChain = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procGetProvCertFromChain   = modWintrust.NewProc("WTHelperGetProvCertFromChain")
)

// cryptProviderCert is the start of CRYPT_PROVIDER_CERT (wintrust.h).
type cryptProviderCert struct {
	size uint32
	cert *windows.CertContext
}

// leafSigner verifies path's Authenticode signature (no UI, no revocation
// check, no network retrieval: ruling R16) and returns its signer's leaf
// certificate, DER-encoded.
func leafSigner(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	d := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	defer func() {
		d.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	}()
	if verr != nil {
		return nil, fmt.Errorf("signature: %w", verr)
	}
	if err := modWintrust.Load(); err != nil {
		return nil, err
	}
	pd, _, _ := procProvDataFromStateData.Call(uintptr(d.StateData))
	if pd == 0 {
		return nil, errors.New("signature: no provider data")
	}
	sgnr, _, _ := procGetProvSignerFromChain.Call(pd, 0, 0, 0)
	if sgnr == 0 {
		return nil, errors.New("signature: no signer")
	}
	pc, _, _ := procGetProvCertFromChain.Call(sgnr, 0)
	if pc == 0 {
		return nil, errors.New("signature: no signer certificate")
	}
	// pc is a pointer wintrust returned (C memory, alive until the state
	// is closed); read through its address so vet sees no uintptr arithmetic.
	c := (*cryptProviderCert)(*(*unsafe.Pointer)(unsafe.Pointer(&pc))).cert
	if c == nil || c.EncodedCert == nil || c.Length == 0 {
		return nil, errors.New("signature: empty signer certificate")
	}
	return bytes.Clone(unsafe.Slice(c.EncodedCert, c.Length)), nil
}
