//go:build windows

// Package winhw is coffer's Windows Hello hardware: a per-vault device key
// and a presence key in the Microsoft Passport Key Storage Provider (the
// NGC KSP), used through ncrypt.dll (ruling R17). The device secret is
// derived from a deterministic RSA PKCS#1 v1.5 signature, so every unlock
// needs a Windows Hello gesture.
//
// The NGC key-name format ("<SID>//<domain>//<name>") and the NgcCacheType /
// PinCacheIsGestureRequired properties are undocumented by Microsoft; see
// docs/superpowers/research/2026-12-12-windows-hw-spike.md. coffer verifies
// both on every key it opens and fails closed.
package winhw

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// BackendName is the device-slot backend name of the Windows Hello backend.
const BackendName = "windows-hello"

const (
	// VaultKeyPrefix starts every device key's domain component. Delete
	// refuses any key whose domain does not carry it.
	VaultKeyPrefix = "coffer-vault-"
	// presenceKeyName is the per-user presence key's domain component.
	presenceKeyName = "coffer-presence"

	vaultIDLen  = 16 // the vault's vault_id length (internal/vault)
	enrollIDLen = 8  // random per-enrollment suffix

	challengeInfo = "coffer device challenge v1"
	secretInfo    = "coffer hello secret v1"
)

func init() {
	// Lookup must not prompt: NewHello touches no provider.
	hw.Register(BackendName, func(string) (hw.Backend, error) { return NewHello() })
}

// promptSem serialises Windows Hello operations of this process: one
// prompt at a time.
var promptSem = make(chan struct{}, 1)

// Hello is the Windows Hello device-key backend (hw.Backend).
//
// Key name: each Enroll creates a fresh key whose domain component is
// "coffer-vault-<32 hex vault id>-<16 hex random>", and the slot handle is
// exactly that ASCII string. The random suffix exists because the vault
// re-enrolls the same vault id (passwd, restore over an existing vault)
// while the old slot's key must stay until the new file is saved; a fixed
// name would collide (NTE_EXISTS) or, if reused, be deleted by the
// re-enroll failure paths while the live slot still needs it.
type Hello struct {
	t      *ncrypt
	prefix string

	once     sync.Once
	strength hw.Strength
}

// NewHello returns the Windows Hello device backend. It does not touch the
// key storage provider (so it never prompts).
func NewHello() (hw.Backend, error) { return newHello(realNCrypt, VaultKeyPrefix), nil }

func newHello(t *ncrypt, prefix string) *Hello {
	if !strings.HasPrefix(prefix, VaultKeyPrefix) {
		panic("winhw: device key prefix must start with " + VaultKeyPrefix)
	}
	return &Hello{t: t, prefix: prefix}
}

func (b *Hello) Name() string { return BackendName }

// Strength is StrengthHardware when TBS reports a TPM 2.0 and the NGC
// provider reports NCRYPT_IMPL_HARDWARE_FLAG (the Task 1 combined rule),
// else StrengthSoftware. This is an inference, not a proof for the key:
// the NGC KSP does not support "Impl Type" on key handles (Task 1 probe:
// NTE_NOT_SUPPORTED), and on this machine the provider reports 3
// (hardware|software). Windows Hello prefers the TPM, but falls back to
// software keys when the TPM is unusable unless the "Use a hardware
// security device" policy is set (Microsoft Learn, PassportForWork CSP
// RequireSecurityDevice); per-key proof needs TPM key attestation
// (KeyCredential.GetAttestationAsync, WinRT), which coffer does not call.
func (b *Hello) Strength() hw.Strength {
	b.once.Do(func() { b.strength = detectStrength(b.t) })
	return b.strength
}

func detectStrength(t *ncrypt) hw.Strength {
	if !t.tpm20() {
		return hw.StrengthSoftware
	}
	prov, err := t.openProvider()
	if err != nil {
		return hw.StrengthSoftware
	}
	defer t.free(prov)
	v, err := t.getProperty(prov, propImplType)
	if err != nil || len(v) != 4 || binary.LittleEndian.Uint32(v)&ncryptImplHardware == 0 {
		return hw.StrengthSoftware
	}
	return hw.StrengthHardware
}

// Enroll creates the vault's Windows Hello key. Finalizing it raises a
// Windows Hello prompt.
func (b *Hello) Enroll(vaultID []byte) ([]byte, error) {
	if len(vaultID) != vaultIDLen {
		return nil, fmt.Errorf("winhw: enroll: vault id is %d bytes, want %d", len(vaultID), vaultIDLen)
	}
	rnd := make([]byte, enrollIDLen)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	dom := b.prefix + hex.EncodeToString(vaultID) + "-" + hex.EncodeToString(rnd)
	promptSem <- struct{}{}
	defer func() { <-promptSem }()
	if err := createKey(b.t, dom, "coffer: create the Windows Hello key for this vault"); err != nil {
		return nil, err
	}
	return []byte(dom), nil
}

// Secret signs SHA-256("coffer device challenge v1" ‖ vaultID) with the
// vault's Hello key (a Windows Hello prompt) and returns
// HKDF-SHA256(signature, salt vaultID, info "coffer hello secret v1"), 32
// bytes.
func (b *Hello) Secret(handle []byte, p hw.Prompt) ([]byte, error) {
	vaultID, dom, err := parseHandle(handle, b.prefix)
	if err != nil {
		return nil, err
	}
	promptSem <- struct{}{}
	defer func() { <-promptSem }()
	t := b.t
	sid, err := t.userSID()
	if err != nil {
		return nil, err
	}
	prov, err := t.openProvider()
	if err != nil {
		return nil, mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	defer t.free(prov)
	key, err := t.openKey(prov, keyName(sid, dom))
	if err != nil {
		return nil, mapStatus("open the vault's Windows Hello key", err, hw.ErrHardwareGone)
	}
	defer t.free(key)
	if err := verifyKey(t, key, sid, dom, true); err != nil {
		return nil, err
	}
	d := challenge(vaultID)
	var sig []byte
	err = withPrompt(t, key, promptText(p), func() error {
		var err error
		sig, err = t.signPKCS1(key, d)
		return err
	})
	if err != nil {
		return nil, mapStatus("sign with the vault's Windows Hello key", err, hw.ErrHardwareGone)
	}
	defer secmem.Wipe(sig)
	if len(sig) != rsaSigLen {
		return nil, fmt.Errorf("winhw: the vault's Windows Hello key gave a %d-byte signature, want %d", len(sig), rsaSigLen)
	}
	return deriveSecret(sig, vaultID)
}

// challenge is SHA-256("coffer device challenge v1" ‖ vaultID).
func challenge(vaultID []byte) []byte {
	h := sha256.New()
	h.Write([]byte(challengeInfo))
	h.Write(vaultID)
	return h.Sum(nil)
}

func deriveSecret(sig, vaultID []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, sig, vaultID, secretInfo, 32)
}

// Delete deletes the vault's Hello key, only after checking that the
// handle and the key's own Name carry this user's SID and a domain that
// starts with "coffer-vault-". A missing key gives hw.ErrHardwareGone.
func (b *Hello) Delete(handle []byte) error {
	_, dom, err := parseHandle(handle, b.prefix)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(dom, VaultKeyPrefix) { // parseHandle guarantees it; belt and braces
		return fmt.Errorf("winhw: refusing to delete key %q: not a coffer vault key", dom)
	}
	return deleteChecked(b.t, dom)
}

// deleteChecked opens <SID>//dom//dom and deletes it if its Name matches.
func deleteChecked(t *ncrypt, dom string) error {
	sid, err := t.userSID()
	if err != nil {
		return err
	}
	prov, err := t.openProvider()
	if err != nil {
		return mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	defer t.free(prov)
	key, err := t.openKey(prov, keyName(sid, dom))
	if err != nil {
		return mapStatus("open the Windows Hello key to delete", err, hw.ErrHardwareGone)
	}
	if err := verifyKey(t, key, sid, dom, false); err != nil {
		t.free(key)
		return fmt.Errorf("winhw: refusing to delete: %w", err)
	}
	if err := t.deleteKey(key); err != nil {
		t.free(key) // NCryptDeleteKey frees the handle only on success
		return mapStatus("delete the Windows Hello key", err, hw.ErrHardwareGone)
	}
	return nil
}

// parseHandle strictly parses a device-slot handle (attacker-controlled
// header data): exactly prefix ‖ 32 lowercase hex (the vault id) ‖ "-" ‖
// 16 lowercase hex. It returns the vault id and the key's domain.
func parseHandle(h []byte, prefix string) (vaultID []byte, dom string, err error) {
	bad := func(why string) error { return fmt.Errorf("winhw: bad device handle: %s", why) }
	want := len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen
	if len(h) > hw.MaxHandleLen || len(h) != want {
		return nil, "", bad(fmt.Sprintf("%d bytes, want %d", len(h), want))
	}
	if !bytes.HasPrefix(h, []byte(prefix)) {
		return nil, "", bad("not a coffer vault key")
	}
	rest := h[len(prefix):]
	idHex, sfx := rest[:2*vaultIDLen], rest[2*vaultIDLen:]
	if sfx[0] != '-' || !lowerHex(idHex) || !lowerHex(sfx[1:]) {
		return nil, "", bad("malformed key name")
	}
	id := make([]byte, vaultIDLen)
	if _, err := hex.Decode(id, idHex); err != nil {
		return nil, "", bad("malformed vault id")
	}
	return id, string(h), nil
}

func lowerHex(b []byte) bool {
	for _, c := range b {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return len(b) > 0
}

// keyName is the NGC key name coffer creates and opens:
// "<SID>//<domain>//<domain>" (empty sub-domain; KeePassWinHello's format,
// confirmed by the Task 1 probe).
func keyName(sid, dom string) string { return sid + "//" + dom + "//" + dom }

// nameMatches checks a key's Name property. The NGC KSP reports it as
// "<SID>/<container guid>/<domain>//<domain>" (Task 1 probe) although the
// key was created as "<SID>//<domain>//<domain>"; both forms are accepted,
// with every component compared exactly.
func nameMatches(got, sid, dom string) bool {
	p := strings.Split(got, "/")
	if len(p) != 5 || p[0] != sid || p[2] != dom || p[3] != "" || p[4] != dom {
		return false
	}
	return p[1] == "" || isGUID(p[1])
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// verifyKey checks the opened key's Name and, when gesture is set, that its
// NgcCacheType is AUTH_MANDATORY (every use needs a Hello gesture). Both
// properties are undocumented; any failure to read them fails closed.
func verifyKey(t *ncrypt, key handle, sid, dom string, gesture bool) error {
	nb, err := t.getProperty(key, propName)
	if err != nil {
		return fmt.Errorf("winhw: read the Windows Hello key's name: %w", err)
	}
	name, ok := fromUTF16Bytes(nb)
	if !ok || !nameMatches(name, sid, dom) {
		return fmt.Errorf("winhw: the Windows Hello key's name %q does not match %q", name, keyName(sid, dom))
	}
	if !gesture {
		return nil
	}
	v, err := t.getProperty(key, propNgcCacheType)
	if err != nil {
		return fmt.Errorf("winhw: read the Windows Hello key's cache policy: %w", err)
	}
	if len(v) != 4 || binary.LittleEndian.Uint32(v) != ngcCacheAuthMandatory {
		return errors.New("winhw: the Windows Hello key does not require a gesture on every use; refusing it")
	}
	return nil
}

// createKey creates and finalizes an RSA-2048 signing key named
// <SID>//dom//dom with NgcCacheType AUTH_MANDATORY. Finalizing prompts.
func createKey(t *ncrypt, dom, text string) error {
	sid, err := t.userSID()
	if err != nil {
		return err
	}
	prov, err := t.openProvider()
	if err != nil {
		return mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	defer t.free(prov)
	key, err := t.createKey(prov, keyName(sid, dom))
	if err != nil {
		return mapStatus("create a Windows Hello key", err, hw.ErrUnavailable)
	}
	defer t.free(key)
	for _, p := range []struct {
		name string
		val  uint32
	}{{propLength, rsaBits}, {propKeyUsage, ncryptAllowSigning}, {propNgcCacheType, ngcCacheAuthMandatory}} {
		if err := t.setProperty(key, p.name, dword(p.val)); err != nil {
			return mapStatus("set the Windows Hello key's "+p.name, err, hw.ErrUnavailable)
		}
	}
	if err := withPrompt(t, key, text, func() error { return t.finalize(key) }); err != nil {
		return mapStatus("finalize the Windows Hello key", err, hw.ErrUnavailable)
	}
	return nil
}

// withPrompt sets the prompt's parent window, text and per-use gesture
// requirement on key, then runs op (which may raise a Hello prompt) while
// the owner window exists.
func withPrompt(t *ncrypt, key handle, text string, op func() error) error {
	hwnd, release, err := t.window()
	if err != nil {
		return fmt.Errorf("%w: no window to own the Windows Hello prompt: %v", hw.ErrUnavailable, err)
	}
	defer release()
	hb := unsafe.Slice((*byte)(unsafe.Pointer(&hwnd)), unsafe.Sizeof(hwnd))
	if err := t.setProperty(key, propHWND, bytes.Clone(hb)); err != nil {
		return err
	}
	if err := t.setProperty(key, propUseContext, utf16Bytes(text)); err != nil {
		return err
	}
	if err := t.setProperty(key, propGestureRequired, dword(1)); err != nil {
		return err
	}
	return op()
}

// promptText is "coffer: <Reason> <Item> for <Requester>", each field
// cleaned with hw.CleanText (policy.Clean), cut to at most 256 UTF-16 code
// units (the Windows limit of the global constraints) without splitting a
// surrogate pair.
func promptText(p hw.Prompt) string {
	p = hw.SanitizePrompt(p, hw.CleanText)
	s := "coffer: " + p.Reason + " " + p.Item
	if p.Requester != "" {
		s += " for " + p.Requester
	}
	n := 0
	for i, r := range s {
		w := utf16.RuneLen(r)
		if w < 0 {
			w = 1
		}
		if n+w > maxPromptUTF16 {
			return s[:i]
		}
		n += w
	}
	return s
}
