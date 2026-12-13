//go:build windows

// Package winhw is coffer's Windows Hello hardware: a per-vault device key
// and a presence key in the Microsoft Passport Key Storage Provider (the
// NGC KSP), used through ncrypt.dll (ruling R17, amended). The device
// secret is a random 32-byte value encrypted at enrollment to the Hello
// key's RSA public key; every unlock decrypts it inside Windows Hello, so
// it needs a Windows Hello gesture. (NGC signing returned
// TPM_20_E_ATTRIBUTES on the target machine; decryption is what
// KeePassWinHello uses.)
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
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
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
	// RequestKeyPrefix starts the domain of an enrollment-request key (one
	// enrolled for hw.PendingEnrollKeyID). Only DeleteRequestKey deletes
	// such keys, and it deletes nothing else (audit A-02 hardening).
	RequestKeyPrefix = "coffer-enroll-"
	// presenceKeyName is the per-user presence key's domain component. The
	// "-v2" keeps it apart from a "coffer-presence" signing-only key an
	// earlier (sign-based) build may have created.
	presenceKeyName = "coffer-presence-v2"

	vaultIDLen  = 16 // the vault's vault_id length (internal/vault)
	enrollIDLen = 8  // random per-enrollment suffix
	secretLen   = 32 // the encrypted device secret and presence challenge

	secretInfo = "coffer hello secret v2"

	// handleVersion is the device-slot handle format (see parseHandle).
	// Version 1 (the sign-based backend) had no version byte: the handle
	// was the bare key domain, starting with 'c'.
	handleVersion = 2

	// keyUsage is the NGC key's NCRYPT_KEY_USAGE_PROPERTY: decrypt and sign,
	// exactly as KeePassWinHello's CreatePersistentKey sets it
	// (sirAndros/KeePassWinHello b3ba3907, src/AuthProviders/WinHelloProvider.cs
	// line 459), the only combination known to work with the NGC KSP.
	// coffer only decrypts.
	keyUsage = ncryptAllowDecrypt | ncryptAllowSigning
)

// padding is the RSA encryption padding a ciphertext was made with; it is
// recorded in the handle.
type padding byte

const (
	padOAEPSHA256 padding = 1 // RSAES-OAEP, SHA-256, MGF1-SHA-256, no label
	padPKCS1v15   padding = 2 // RSAES-PKCS1-v1_5

	// usePadding is what Enroll and the presence use: PKCS#1 v1.5, measured
	// on the reference PC (realhw run 2026-12-13): the Passport KSP refuses
	// OAEP-SHA256 decryption with NTE_INVALID_PARAMETER (0x80090027) and
	// accepts PKCS#1 v1.5, as KeePassWinHello uses (NCRYPT_PAD_PKCS1_FLAG).
	// RFC 8017 still allows RSAES-PKCS1-v1_5 for a session-key-like value
	// such as this 32-byte random secret; the padding-oracle risk
	// (Bleichenbacher) needs many chosen-ciphertext decryptions, and every
	// decryption here needs a fresh Windows Hello gesture
	// (known-limitations §17). OAEP handles are still decrypted.
	usePadding = padPKCS1v15
)

func (p padding) String() string {
	switch p {
	case padOAEPSHA256:
		return "OAEP-SHA256"
	case padPKCS1v15:
		return "PKCS#1 v1.5"
	}
	return fmt.Sprintf("unknown %d", byte(p))
}

func init() {
	// Lookup must not prompt: NewHello touches no provider.
	hw.Register(BackendName, func(string) (hw.Backend, error) { return NewHello() })
}

// promptSem serialises Windows Hello operations of this process: one
// prompt at a time.
var promptSem = make(chan struct{}, 1)

// promptWait bounds how long a device-key operation waits for promptSem
// (audit E-04). A presence prompt whose caller gave up keeps the semaphore
// until NCryptDecrypt returns, which Windows may take hours to do; the
// next unlock then fails with a clear error instead of hanging.
var promptWait = 60 * time.Second

// acquirePrompt takes promptSem, waiting at most promptWait.
func acquirePrompt() error {
	select {
	case promptSem <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(promptWait)
	defer t.Stop()
	select {
	case promptSem <- struct{}{}:
		return nil
	case <-t.C:
		return errors.New("winhw: another Windows Hello prompt of the coffer agent is still open (perhaps one whose " +
			"request was given up); answer or cancel it, or wait for Windows to close it, then try again")
	}
}

func releasePrompt() { <-promptSem }

// Hello is the Windows Hello device-key backend (hw.Backend).
//
// Key name: each Enroll creates a fresh key whose domain component is
// "coffer-vault-<32 hex vault id>-<16 hex random>" ("coffer-enroll-…" for
// an enrollment-request key, vault id hw.PendingEnrollKeyID), and the slot
// handle carries it (see parseHandle). The random suffix exists because the vault
// re-enrolls the same vault id (passwd, restore over an existing vault)
// while the old slot's key must stay until the new file is saved; a fixed
// name would collide (NTE_EXISTS) or, if reused, be deleted by the
// re-enroll failure paths while the live slot still needs it.
type Hello struct {
	t         *ncrypt
	prefix    string // vault keys
	reqPrefix string // enrollment-request keys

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
	return &Hello{t: t, prefix: prefix, reqPrefix: RequestKeyPrefix + strings.TrimPrefix(prefix, VaultKeyPrefix)}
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

// Enroll creates the vault's Windows Hello key (finalizing it raises a
// Windows Hello prompt), exports its RSA public key (no prompt), encrypts a
// fresh random 32-byte secret to it in Go and returns the handle
// (version ‖ padding ‖ key domain ‖ ciphertext). The plaintext is wiped.
func (b *Hello) Enroll(vaultID []byte) ([]byte, error) {
	if len(vaultID) != vaultIDLen {
		return nil, fmt.Errorf("winhw: enroll: vault id is %d bytes, want %d", len(vaultID), vaultIDLen)
	}
	rnd := make([]byte, enrollIDLen)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	prefix, text := b.prefix, "coffer: create the Windows Hello key for this vault"
	if bytes.Equal(vaultID, hw.PendingEnrollKeyID()) {
		prefix, text = b.reqPrefix, "coffer: create the Windows Hello key for an enrollment request"
	}
	dom := prefix + hex.EncodeToString(vaultID) + "-" + hex.EncodeToString(rnd)
	if err := acquirePrompt(); err != nil {
		return nil, err
	}
	defer releasePrompt()
	pub, err := createKey(b.t, dom, text, nil)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, secretLen)
	defer secmem.Wipe(secret)
	var ct []byte
	if _, err = rand.Read(secret); err == nil {
		ct, err = encryptTo(pub, secret, usePadding)
	}
	if err != nil {
		if derr := deleteChecked(b.t, dom); derr != nil {
			err = fmt.Errorf("%w (and the new key %s was not deleted: %v)", err, dom, derr)
		}
		return nil, fmt.Errorf("winhw: enroll: %w", err)
	}
	h := make([]byte, 0, 2+len(dom)+len(ct))
	h = append(h, handleVersion, byte(usePadding))
	h = append(h, dom...)
	return append(h, ct...), nil
}

// encryptTo encrypts msg to pub with pad.
func encryptTo(pub *rsa.PublicKey, msg []byte, pad padding) ([]byte, error) {
	switch pad {
	case padOAEPSHA256:
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	case padPKCS1v15:
		return rsa.EncryptPKCS1v15(rand.Reader, pub, msg)
	}
	return nil, fmt.Errorf("winhw: unknown padding %d", pad)
}

// Secret decrypts the handle's ciphertext with the vault's Hello key (a
// Windows Hello prompt) and returns HKDF-SHA256(plaintext, salt vaultID,
// info "coffer hello secret v2"), 32 bytes.
func (b *Hello) Secret(handle []byte, p hw.Prompt) ([]byte, error) {
	hd, err := b.parse(handle)
	if err != nil {
		return nil, err
	}
	if err := acquirePrompt(); err != nil {
		return nil, err
	}
	defer releasePrompt()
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
	key, err := t.openKey(prov, keyName(sid, hd.dom), false) // will decrypt
	if err != nil {
		return nil, mapStatus("open the vault's Windows Hello key", err, hw.ErrHardwareGone)
	}
	defer t.free(key)
	if err := verifyKey(t, key, sid, hd.dom, true); err != nil {
		return nil, err
	}
	var pt []byte
	err = withPrompt(t, key, promptText(p), true, nil, func() error {
		var err error
		pt, err = t.decrypt(key, hd.ct, hd.pad)
		return err
	})
	defer secmem.Wipe(pt)
	if err != nil {
		return nil, mapDecrypt("decrypt with the vault's Windows Hello key", hd.pad, err, hw.ErrHardwareGone)
	}
	if len(pt) != secretLen {
		return nil, fmt.Errorf("winhw: the vault's Windows Hello key decrypted %d bytes, want %d", len(pt), secretLen)
	}
	return hkdf.Key(sha256.New, pt, hd.vaultID, secretInfo, 32)
}

// KeyID names the Windows Hello key handle refers to: its key domain, the
// name Delete deletes. Handles with another padding byte or ciphertext can
// name the same key, so callers compare keys by KeyID, never by handle
// bytes (transfer's guard for the vault's own key, audit finding A-02).
func (b *Hello) KeyID(handle []byte) (string, error) {
	hd, err := b.parse(handle)
	if err != nil {
		return "", err
	}
	return hd.dom, nil
}

// Delete deletes the vault's Hello key, only after checking that the
// handle and the key's own Name carry this user's SID and a domain that
// starts with "coffer-vault-" (an enrollment-request key is refused: see
// DeleteRequestKey). A missing key gives hw.ErrHardwareGone.
func (b *Hello) Delete(handle []byte) error {
	hd, err := parseHandle(handle, b.prefix)
	if err != nil {
		return err
	}
	dom := hd.dom
	if !strings.HasPrefix(dom, VaultKeyPrefix) { // parseHandle guarantees it; belt and braces
		return fmt.Errorf("winhw: refusing to delete key %q: not a coffer vault key", dom)
	}
	// Like every NCrypt use of a Hello key, not concurrently with a prompt.
	if err := acquirePrompt(); err != nil {
		return err
	}
	defer releasePrompt()
	return deleteChecked(b.t, dom)
}

// DeleteRequestKey implements hw.RequestKeyDeleter: it deletes the key of
// handle only if it is an enrollment-request key ("coffer-enroll-<hex of
// hw.PendingEnrollKeyID>-…", checked on the handle and on the key's Name).
// Every other handle, a vault key's included, gives hw.ErrNotRequestKey
// before NCrypt is called. A missing key gives hw.ErrHardwareGone.
func (b *Hello) DeleteRequestKey(handle []byte) error {
	hd, err := b.parseRequest(handle)
	if err != nil {
		return fmt.Errorf("%w (%v)", hw.ErrNotRequestKey, err)
	}
	if !strings.HasPrefix(hd.dom, RequestKeyPrefix) { // parseRequest guarantees it; belt and braces
		return fmt.Errorf("%w (key %q)", hw.ErrNotRequestKey, hd.dom)
	}
	if err := acquirePrompt(); err != nil {
		return err
	}
	defer releasePrompt()
	return deleteChecked(b.t, hd.dom)
}

// parse parses a vault-key or an enrollment-request-key handle.
func (b *Hello) parse(h []byte) (devHandle, error) {
	if len(h) > 2 && bytes.HasPrefix(h[2:], []byte(b.reqPrefix)) {
		return b.parseRequest(h)
	}
	return parseHandle(h, b.prefix)
}

// parseRequest parses an enrollment-request-key handle: the request prefix
// and the vault id hw.PendingEnrollKeyID, nothing else.
func (b *Hello) parseRequest(h []byte) (devHandle, error) {
	hd, err := parseHandle(h, b.reqPrefix)
	if err != nil {
		return devHandle{}, err
	}
	if !bytes.Equal(hd.vaultID, hw.PendingEnrollKeyID()) {
		return devHandle{}, errors.New("winhw: bad device handle: an enrollment-request key name with another vault id")
	}
	return hd, nil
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
	key, err := t.openKey(prov, keyName(sid, dom), true) // delete only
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

// devHandle is a parsed device-slot handle.
type devHandle struct {
	vaultID []byte
	dom     string // the key's domain component
	pad     padding
	ct      []byte // RSA ciphertext of the device secret, rsaModLen bytes
}

// parseHandle strictly parses a device-slot handle (attacker-controlled
// header data). Version 2 is exactly:
//
//	0x02 ‖ padding (1 OAEP-SHA256 | 2 PKCS#1 v1.5) ‖
//	prefix ‖ 32 lowercase hex (the vault id) ‖ "-" ‖ 16 lowercase hex ‖
//	256-byte ciphertext
//
// A version-1 (sign-based) handle is refused with a clear error.
func parseHandle(h []byte, prefix string) (devHandle, error) {
	bad := func(why string) error { return fmt.Errorf("winhw: bad device handle: %s", why) }
	domLen := len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen
	want := 2 + domLen + rsaModLen
	if len(h) > hw.MaxHandleLen {
		return devHandle{}, bad(fmt.Sprintf("%d bytes, want %d", len(h), want))
	}
	if len(h) > 0 && h[0] == VaultKeyPrefix[0] {
		return devHandle{}, errors.New("winhw: this device handle is from an earlier, signature-based Windows Hello backend, which never worked and is no longer supported; enroll the vault's device key again (coffer restore from the backup or recovery key)")
	}
	if len(h) != want {
		return devHandle{}, bad(fmt.Sprintf("%d bytes, want %d", len(h), want))
	}
	if h[0] != handleVersion {
		return devHandle{}, bad(fmt.Sprintf("unsupported version %d", h[0]))
	}
	pad := padding(h[1])
	if pad != padOAEPSHA256 && pad != padPKCS1v15 {
		return devHandle{}, bad(fmt.Sprintf("unknown padding %d", h[1]))
	}
	d := h[2 : 2+domLen]
	if !bytes.HasPrefix(d, []byte(prefix)) {
		return devHandle{}, bad("not a coffer vault key")
	}
	rest := d[len(prefix):]
	idHex, sfx := rest[:2*vaultIDLen], rest[2*vaultIDLen:]
	if sfx[0] != '-' || !lowerHex(idHex) || !lowerHex(sfx[1:]) {
		return devHandle{}, bad("malformed key name")
	}
	id := make([]byte, vaultIDLen)
	if _, err := hex.Decode(id, idHex); err != nil {
		return devHandle{}, bad("malformed vault id")
	}
	return devHandle{vaultID: id, dom: string(d), pad: pad, ct: bytes.Clone(h[2+domLen:])}, nil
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
// NgcCacheType is AUTH_MANDATORY (every use needs a Hello gesture) and that
// its Key Usage allows decryption but not key import (an imported key was
// known to someone outside the TPM; KeePassWinHello's
// VerifyPersistentKeyIntegrity makes the same import check). Name and
// NgcCacheType are undocumented; any failure to read a property fails
// closed.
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
	u, err := t.getProperty(key, propKeyUsage)
	if err != nil {
		return fmt.Errorf("winhw: read the Windows Hello key's usage: %w", err)
	}
	if len(u) != 4 {
		return fmt.Errorf("winhw: the Windows Hello key's usage is %d bytes, want 4", len(u))
	}
	if uv := binary.LittleEndian.Uint32(u); uv&ncryptAllowDecrypt == 0 || uv&ncryptAllowKeyImport != 0 {
		return fmt.Errorf("winhw: the Windows Hello key's usage 0x%x does not allow decryption or allows key import; refusing it", uv)
	}
	return nil
}

// createKey creates and finalizes an RSA-2048 key named <SID>//dom//dom
// with usage decrypt|sign and NgcCacheType AUTH_MANDATORY, then exports its
// public key from the same handle (silently). Finalizing prompts; abandon
// is as for withPrompt. The caller holds promptSem.
func createKey(t *ncrypt, dom, text string, abandon <-chan struct{}) (*rsa.PublicKey, error) {
	sid, err := t.userSID()
	if err != nil {
		return nil, err
	}
	prov, err := t.openProvider()
	if err != nil {
		return nil, mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	defer t.free(prov)
	key, err := t.createKey(prov, keyName(sid, dom))
	if err != nil {
		return nil, mapStatus("create a Windows Hello key", err, hw.ErrUnavailable)
	}
	defer t.free(key)
	for _, p := range []struct {
		name string
		val  uint32
	}{{propLength, rsaBits}, {propKeyUsage, keyUsage}, {propNgcCacheType, ngcCacheAuthMandatory}} {
		if err := t.setProperty(key, p.name, dword(p.val)); err != nil {
			return nil, mapStatus("set the Windows Hello key's "+p.name, err, hw.ErrUnavailable)
		}
	}
	// As in the Task 1 probe: no PinCacheIsGestureRequired before finalize.
	if err := withPrompt(t, key, text, false, abandon, func() error { return t.finalize(key) }); err != nil {
		return nil, mapStatus("finalize the Windows Hello key", err, hw.ErrUnavailable)
	}
	pub, err := publicKey(t, key)
	if err != nil { // the key exists now: do not leave it behind
		if derr := deleteChecked(t, dom); derr != nil {
			err = fmt.Errorf("%w (and the new key %s was not deleted: %v)", err, dom, derr)
		}
		return nil, err
	}
	return pub, nil
}

// publicKey exports and parses key's RSA public key (no prompt).
func publicKey(t *ncrypt, key handle) (*rsa.PublicKey, error) {
	blob, err := t.exportPublic(key)
	if err != nil {
		return nil, mapStatus("export the Windows Hello key's public key", err, hw.ErrUnavailable)
	}
	return parseRSAPublicBlob(blob)
}

// parseRSAPublicBlob strictly parses a BCRYPT_RSAPUBLIC_BLOB of an RSA-2048
// key: BCRYPT_RSAKEY_BLOB {Magic "RSA1", BitLength, cbPublicExp, cbModulus,
// cbPrime1, cbPrime2} (little-endian uint32s), then the big-endian public
// exponent and modulus (Microsoft Learn, BCRYPT_RSAKEY_BLOB).
func parseRSAPublicBlob(b []byte) (*rsa.PublicKey, error) {
	bad := func(why string) error { return fmt.Errorf("winhw: bad Windows Hello public key: %s", why) }
	if len(b) < 24 {
		return nil, bad("short header")
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(b[4*i:]) }
	magic, bits, cbExp, cbMod, cbP, cbQ := u(0), u(1), u(2), u(3), u(4), u(5)
	switch {
	case magic != bcryptRSAPublicMagic:
		return nil, bad(fmt.Sprintf("magic 0x%08x", magic))
	case bits != rsaBits || cbMod != rsaModLen:
		return nil, bad(fmt.Sprintf("%d bits, %d-byte modulus; want %d", bits, cbMod, rsaBits))
	case cbExp < 1 || cbExp > 4:
		return nil, bad(fmt.Sprintf("%d-byte exponent", cbExp))
	case cbP != 0 || cbQ != 0:
		return nil, bad("carries private primes")
	case uint64(len(b)) != 24+uint64(cbExp)+uint64(cbMod):
		return nil, bad(fmt.Sprintf("%d bytes, want %d", len(b), 24+cbExp+cbMod))
	}
	var e uint64
	for _, c := range b[24 : 24+cbExp] {
		e = e<<8 | uint64(c)
	}
	mod := b[24+cbExp:]
	if e < 3 || e%2 == 0 || e > 1<<31-1 {
		return nil, bad(fmt.Sprintf("exponent %d", e))
	}
	if mod[0]&0x80 == 0 {
		return nil, bad("modulus shorter than 2048 bits")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: int(e)}, nil
}

// withPrompt sets the prompt's parent window and text on key (and, for a
// use of a finalized key, the per-use gesture requirement
// PinCacheIsGestureRequired=1, set before each use as KeePassWinHello and
// the Task 1 probe do), then runs op (which may raise a Hello prompt) while
// the owner window exists. If abandon (may be nil) is closed first, the
// owner window is destroyed at once, while op still runs: the caller gave
// up on the prompt, and Windows may then dismiss it (audit E-04).
func withPrompt(t *ncrypt, key handle, text string, gesture bool, abandon <-chan struct{}, op func() error) error {
	hwnd, rel, err := t.window()
	if err != nil {
		// A fault, not "no Hello" (audit E-03): another process on the
		// desktop can make window creation fail.
		return fmt.Errorf("winhw: no window to own the Windows Hello prompt: %w", err)
	}
	var once sync.Once
	release := func() { once.Do(rel) }
	defer release()
	if abandon != nil {
		stop := make(chan struct{})
		defer close(stop) // runs before release
		go func() {
			select {
			case <-abandon:
				release()
			case <-stop:
			}
		}()
	}
	hb := unsafe.Slice((*byte)(unsafe.Pointer(&hwnd)), unsafe.Sizeof(hwnd))
	if err := t.setProperty(key, propHWND, bytes.Clone(hb)); err != nil {
		return err
	}
	if err := t.setProperty(key, propUseContext, utf16Bytes(text)); err != nil {
		return err
	}
	if gesture {
		if err := t.setProperty(key, propGestureRequired, dword(1)); err != nil {
			return err
		}
	}
	return op()
}

// promptText is the Windows Hello Use Context: hw.ComposePrompt within the
// 256 UTF-16-unit Windows limit of the global constraints (Reason and
// Requester always shown, only the Item truncated).
func promptText(p hw.Prompt) string { return hw.ComposePrompt(p, maxPromptUTF16) }
