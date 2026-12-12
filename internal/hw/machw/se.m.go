//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// The Secure Enclave device key.
//
// Apple documentation relied on (developer.apple.com):
//   - "Protecting keys with the Secure Enclave": kSecAttrTokenID =
//     kSecAttrTokenIDSecureEnclave makes generation happen inside the SE;
//     SE keys are NIST P-256 only and serve signatures and ECDH;
//     kSecAttrIsPermanent stores the private key in the keychain, tagged
//     for later retrieval; privateKeyUsage is needed for the key to be
//     usable at all.
//   - SecAccessControlCreateFlags.or: "Indicates that at least one
//     constraint must be satisfied." So privateKeyUsage | biometryAny |
//     or | devicePasscode = usable key, unlocked by any enrolled finger OR
//     the login password (spec §5: biometryAny, not biometryCurrentSet, so
//     enrolling a finger does not destroy the key).
//   - kSecUseAuthenticationContext: with a context that has not been
//     authenticated, "the system attempts authentication on the context";
//     LAContext.localizedReason (macOS 10.13+) is "the localized
//     explanation for authentication shown in the dialog". That is how the
//     ECDH prompt gets coffer's text (kSecUseOperationPrompt is deprecated).
//   - kSecUseDataProtectionKeychain: treat the item like an iOS keychain
//     item; SE keys live there.
//   - SecKeyCopyKeyExchangeResult with kSecKeyAlgorithmECDHKeyExchangeCofactor
//     (macOS 10.12+; for P-256 the cofactor is 1, so it equals the
//     standard ECDH); the parameters dictionary is empty (RequestedSize /
//     SharedInfo are for the X963 variants). If the key does not report
//     the cofactor variant as supported, ...Standard is used (identical
//     output for P-256).
//
// Handle (attacker-controlled header data; parsed strictly, fixed length,
// ASCII):
//
//	<label> ":" <kind> ":" <130 lowercase hex: peer point> ":" <130 lowercase hex: SE public key>
//
// label = prefix ‖ 32 lowercase hex vault id ‖ "-" ‖ 16 lowercase hex
// random; it is the SE key's kSecAttrApplicationTag and kSecAttrLabel.
// kind is 'p' (a permanent keychain key) or 'e' (a process-lifetime key,
// only ever created by tests; a later process sees hw.ErrHardwareGone).
// The peer point is a per-vault P-256 point with no known discrete log
// (newPeerPoint: random x, y from the curve equation), so no software
// scalar exists that could reproduce the ECDH without the Secure Enclave.
// The SE public key pins which SE key is the vault's: a lookup by tag only accepts a key whose public key matches, so
// a same-tag key planted by another process is refused, and Delete never
// removes a key that is not the enrolled one. Both points are uncompressed
// X9.63 (0x04 ‖ X ‖ Y) and validated as P-256 points in Go before any of
// it reaches C.

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>

#define COFFER_DOM_OTHER 0
#define COFFER_DOM_OSSTATUS 1
#define COFFER_DOM_LA 2
#define COFFER_DOM_TK 3

// Return codes besides 0 (ok) and 1 (an error in *dom / *code).
#define COFFER_SE_BADPUB 2   // the key's public key could not be exported as 65 bytes
#define COFFER_SE_MISMATCH 3 // keys with the tag exist but none has the handle's public key
#define COFFER_SE_BADLEN 4   // the ECDH result was not 32 bytes

static void coffer_se_wipe(void *p, size_t n) {
	volatile uint8_t *v = (volatile uint8_t *)p;
	while (n--) {
		*v++ = 0;
	}
}

// coffer_se_cferr records a CFError's domain class and code, then
// releases it (NULL is allowed).
static void coffer_se_cferr(CFErrorRef e, int *dom, long *code) {
	*dom = COFFER_DOM_OTHER;
	*code = 0;
	if (e == NULL) {
		return;
	}
	*code = (long)CFErrorGetCode(e);
	CFStringRef d = CFErrorGetDomain(e);
	if (d != NULL) {
		if (CFEqual(d, kCFErrorDomainOSStatus)) {
			*dom = COFFER_DOM_OSSTATUS;
		} else if (CFEqual(d, CFSTR("com.apple.LocalAuthentication"))) {
			*dom = COFFER_DOM_LA;
		} else if (CFEqual(d, CFSTR("CryptoTokenKit"))) {
			*dom = COFFER_DOM_TK;
		}
	}
	CFRelease(e);
}

static void coffer_se_status(OSStatus st, int *dom, long *code) {
	*dom = COFFER_DOM_OSSTATUS;
	*code = (long)st;
}

// coffer_se_query is the base query for coffer's SE private keys with tag.
static NSMutableDictionary *coffer_se_query(const void *tag, int tagLen) {
	return [@{
		(__bridge id)kSecClass : (__bridge id)kSecClassKey,
		(__bridge id)kSecAttrKeyClass : (__bridge id)kSecAttrKeyClassPrivate,
		(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
		(__bridge id)kSecAttrApplicationTag : [NSData dataWithBytes:tag length:(NSUInteger)tagLen],
		(__bridge id)kSecAttrTokenID : (__bridge id)kSecAttrTokenIDSecureEnclave,
		(__bridge id)kSecUseDataProtectionKeychain : @YES,
	} mutableCopy];
}

// coffer_se_pub writes key's public key (X9.63 uncompressed, 65 bytes) to
// out. It returns 0 on success.
static int coffer_se_pub(SecKeyRef key, uint8_t *out) {
	SecKeyRef pub = SecKeyCopyPublicKey(key);
	if (pub == NULL) {
		return COFFER_SE_BADPUB;
	}
	CFDataRef d = SecKeyCopyExternalRepresentation(pub, NULL);
	CFRelease(pub);
	if (d == NULL) {
		return COFFER_SE_BADPUB;
	}
	int rc = COFFER_SE_BADPUB;
	if (CFDataGetLength(d) == 65) {
		memcpy(out, CFDataGetBytePtr(d), 65);
		rc = 0;
	}
	CFRelease(d);
	return rc;
}

// coffer_se_delete_tag deletes every coffer SE private key with tag. Used
// only to undo a key this process created a moment ago (its tag has a
// fresh random suffix, so nothing else carries it).
static void coffer_se_delete_tag(const void *tag, int tagLen) {
	@autoreleasepool {
		SecItemDelete((__bridge CFDictionaryRef)coffer_se_query(tag, tagLen));
	}
}

// coffer_se_create creates a P-256 key in the Secure Enclave. permanent:
// stored in the data protection keychain under tag (no access group is
// set). withACL: privateKeyUsage | biometryAny | or | devicePasscode, item
// accessible when unlocked, this device only. On success the public key is
// in pubOut and *refOut holds a +1 SecKeyRef the caller must release.
static int coffer_se_create(const void *tag, int tagLen, int permanent, int withACL,
                            uint8_t *pubOut, uintptr_t *refOut, int *dom, long *code) {
	@autoreleasepool {
		*refOut = 0;
		*dom = COFFER_DOM_OTHER;
		*code = 0;
		CFErrorRef err = NULL;
		SecAccessControlRef acl = NULL;
		if (withACL) {
			acl = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
				kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
				kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryAny |
					kSecAccessControlOr | kSecAccessControlDevicePasscode,
				&err);
			if (acl == NULL) {
				coffer_se_cferr(err, dom, code);
				return 1;
			}
		}
		NSMutableDictionary *priv = [NSMutableDictionary dictionary];
		priv[(__bridge id)kSecAttrIsPermanent] = permanent ? @YES : @NO;
		if (permanent) {
			priv[(__bridge id)kSecAttrApplicationTag] = [NSData dataWithBytes:tag length:(NSUInteger)tagLen];
			NSString *label = [[NSString alloc] initWithBytes:tag length:(NSUInteger)tagLen encoding:NSASCIIStringEncoding];
			if (label != nil) {
				priv[(__bridge id)kSecAttrLabel] = label;
			}
		}
		if (acl != NULL) {
			priv[(__bridge id)kSecAttrAccessControl] = (__bridge id)acl;
		}
		NSMutableDictionary *attrs = [@{
			(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
			(__bridge id)kSecAttrKeySizeInBits : @256,
			(__bridge id)kSecAttrTokenID : (__bridge id)kSecAttrTokenIDSecureEnclave,
			(__bridge id)kSecPrivateKeyAttrs : priv,
		} mutableCopy];
		if (permanent) {
			attrs[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
		}
		SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &err);
		if (acl != NULL) {
			CFRelease(acl); // the dictionaries hold their own reference
		}
		if (key == NULL) {
			coffer_se_cferr(err, dom, code);
			return 1;
		}
		int rc = coffer_se_pub(key, pubOut);
		if (rc != 0) {
			CFRelease(key);
			if (permanent) {
				coffer_se_delete_tag(tag, tagLen);
			}
			return rc;
		}
		*refOut = (uintptr_t)key;
		return 0;
	}
}

// coffer_se_find looks up the SE private key with tag whose public key is
// sePub. ctx (may be nil) is bound to the returned key for authentication.
// On success *out is a +1 SecKeyRef. Looking a key up never prompts; only
// using it does.
static int coffer_se_find(const void *tag, int tagLen, const uint8_t *sePub, LAContext *ctx,
                          SecKeyRef *out, int *dom, long *code) {
	*out = NULL;
	NSMutableDictionary *q = coffer_se_query(tag, tagLen);
	q[(__bridge id)kSecReturnRef] = @YES;
	q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
	if (ctx != nil) {
		q[(__bridge id)kSecUseAuthenticationContext] = ctx;
	}
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
	if (st != errSecSuccess) {
		coffer_se_status(st, dom, code);
		return 1;
	}
	if (res == NULL) {
		coffer_se_status(errSecItemNotFound, dom, code);
		return 1;
	}
	NSArray *items;
	if (CFGetTypeID(res) == CFArrayGetTypeID()) {
		items = (NSArray *)CFBridgingRelease(res);
	} else {
		items = @[ (id)CFBridgingRelease(res) ];
	}
	for (id it in items) {
		CFTypeRef k = (__bridge CFTypeRef)it;
		if (CFGetTypeID(k) != SecKeyGetTypeID()) {
			continue;
		}
		uint8_t pub[65];
		if (coffer_se_pub((SecKeyRef)k, pub) == 0 && memcmp(pub, sePub, 65) == 0) {
			*out = (SecKeyRef)CFRetain(k);
			return 0;
		}
	}
	return COFFER_SE_MISMATCH;
}

// coffer_se_ecdh computes the raw ECDH shared secret (32 bytes, into out)
// of the vault's SE key and the peer point. A non-zero ephemeralRef is a
// process-lifetime key (tests) used instead of a keychain lookup. reason
// is the LocalAuthentication dialog text. The shared-secret CFData is
// wiped before it is released.
static int coffer_se_ecdh(const void *tag, int tagLen, const uint8_t *sePub, const uint8_t *peer,
                          uintptr_t ephemeralRef, const char *reason, uint8_t *out, int *dom, long *code) {
	@autoreleasepool {
		*dom = COFFER_DOM_OTHER;
		*code = 0;
		LAContext *ctx = nil;
		SecKeyRef key = NULL;
		if (ephemeralRef != 0) {
			key = (SecKeyRef)CFRetain((CFTypeRef)ephemeralRef);
		} else {
			ctx = [[LAContext alloc] init];
			NSString *r = [NSString stringWithUTF8String:reason];
			if (r != nil && r.length > 0) {
				ctx.localizedReason = r;
			}
			int rc = coffer_se_find(tag, tagLen, sePub, ctx, &key, dom, code);
			if (rc != 0) {
				[ctx invalidate];
				return rc;
			}
		}
		CFErrorRef err = NULL;
		NSDictionary *pubAttrs = @{
			(__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
			(__bridge id)kSecAttrKeyClass : (__bridge id)kSecAttrKeyClassPublic,
			(__bridge id)kSecAttrKeySizeInBits : @256,
		};
		CFDataRef peerData = CFDataCreate(kCFAllocatorDefault, peer, 65);
		SecKeyRef peerKey = NULL;
		if (peerData != NULL) {
			peerKey = SecKeyCreateWithData(peerData, (__bridge CFDictionaryRef)pubAttrs, &err);
			CFRelease(peerData);
		}
		if (peerKey == NULL) {
			coffer_se_cferr(err, dom, code);
			CFRelease(key);
			[ctx invalidate];
			return 1;
		}
		SecKeyAlgorithm alg = kSecKeyAlgorithmECDHKeyExchangeCofactor;
		if (!SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeKeyExchange, alg)) {
			alg = kSecKeyAlgorithmECDHKeyExchangeStandard;
		}
		// Blocks while the Touch ID / password dialog is up.
		CFDataRef shared = SecKeyCopyKeyExchangeResult(key, alg, peerKey, (__bridge CFDictionaryRef) @{}, &err);
		CFRelease(peerKey);
		CFRelease(key);
		[ctx invalidate]; // no reuse of this authentication
		if (shared == NULL) {
			coffer_se_cferr(err, dom, code);
			return 1;
		}
		int rc = 0;
		CFIndex n = CFDataGetLength(shared);
		if (n == 32) {
			memcpy(out, CFDataGetBytePtr(shared), 32);
		} else {
			rc = COFFER_SE_BADLEN;
		}
		if (n > 0) {
			// The CFData is ours alone (+1, never shared); wipe its storage.
			coffer_se_wipe((void *)CFDataGetBytePtr(shared), (size_t)n);
		}
		CFRelease(shared);
		return rc;
	}
}

// coffer_se_delete deletes the vault's SE key: only the key with tag whose
// public key is sePub. SecItemDelete removes every match and has no match
// limit, so the delete query carries the verified key's
// kSecAttrApplicationLabel (unique per public key) besides the tag; if
// the attributes lack it, the verified reference itself (kSecValueRef).
static int coffer_se_delete(const void *tag, int tagLen, const uint8_t *sePub, int *dom, long *code) {
	@autoreleasepool {
		*dom = COFFER_DOM_OTHER;
		*code = 0;
		SecKeyRef key = NULL;
		int rc = coffer_se_find(tag, tagLen, sePub, nil, &key, dom, code);
		if (rc != 0) {
			return rc;
		}
		NSDictionary *attrs = (NSDictionary *)CFBridgingRelease(SecKeyCopyAttributes(key));
		id appLabel = attrs[(__bridge id)kSecAttrApplicationLabel];
		NSMutableDictionary *q;
		if ([appLabel isKindOfClass:[NSData class]] && [(NSData *)appLabel length] > 0) {
			q = coffer_se_query(tag, tagLen);
			q[(__bridge id)kSecAttrApplicationLabel] = appLabel;
		} else {
			q = [@{
				(__bridge id)kSecClass : (__bridge id)kSecClassKey,
				(__bridge id)kSecValueRef : (__bridge id)key,
				(__bridge id)kSecUseDataProtectionKeychain : @YES,
			} mutableCopy];
		}
		OSStatus st = SecItemDelete((__bridge CFDictionaryRef)q);
		q = nil;
		CFRelease(key);
		if (st != errSecSuccess) {
			coffer_se_status(st, dom, code);
			return 1;
		}
		return 0;
	}
}

static void coffer_se_release(uintptr_t ref) {
	if (ref != 0) {
		CFRelease((CFTypeRef)ref);
	}
}
*/
import "C"

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// BackendName is the device-slot backend name of the Secure Enclave backend.
const BackendName = "macos-se"

const (
	// VaultKeyPrefix starts every SE key's tag/label. Delete refuses any
	// handle whose label does not carry it.
	VaultKeyPrefix = "coffer-vault-"

	vaultIDLen  = 16 // the vault's vault_id length (internal/vault)
	enrollIDLen = 8  // random per-enrollment suffix
	pointLen    = 65 // uncompressed P-256 point
	secretInfo  = "coffer se secret v1"

	kindPermanent = 'p'
	kindEphemeral = 'e'
)

// C return codes besides 0 / 1 (COFFER_SE_* in the preamble).
const (
	seBadPub   = 2
	seMismatch = 3
	seBadLen   = 4
)

func init() {
	// Lookup must not prompt: NewSecureEnclave touches neither the SE nor
	// the keychain.
	hw.Register(BackendName, func(string) (hw.Backend, error) { return NewSecureEnclave() })
}

// seSem serialises Secure Enclave operations of this process: one prompt
// at a time.
var seSem = make(chan struct{}, 1)

// SecureEnclave is the Secure Enclave device-key backend (hw.Backend).
type SecureEnclave struct {
	prefix string
	// allowEphemeral (tests only): when the keychain refuses a permanent
	// key for lack of an entitlement, create a process-lifetime SE key
	// instead, so an unsigned test binary still exercises the SE, the
	// access control, the prompt and the ECDH. Never set for a real
	// vault: such a key dies with the process.
	allowEphemeral bool

	mu    sync.Mutex
	ephem map[string]C.uintptr_t // label → +1 SecKeyRef (allowEphemeral only)
}

// NewSecureEnclave returns the Secure Enclave backend. It touches neither
// the Secure Enclave nor the keychain (so it never prompts); use
// SecureEnclaveAvailable to probe.
func NewSecureEnclave() (hw.Backend, error) { return newSecureEnclave(VaultKeyPrefix), nil }

func newSecureEnclave(prefix string) *SecureEnclave {
	if !strings.HasPrefix(prefix, VaultKeyPrefix) {
		panic("machw: device key prefix must start with " + VaultKeyPrefix)
	}
	return &SecureEnclave{prefix: prefix, ephem: map[string]C.uintptr_t{}}
}

func (b *SecureEnclave) Name() string { return BackendName }

// Strength is StrengthHardware: the private key is generated in, and never
// leaves, the Secure Enclave.
func (b *SecureEnclave) Strength() hw.Strength { return hw.StrengthHardware }

// SecureEnclaveAvailable reports whether this Mac can create a Secure
// Enclave key: it creates a process-lifetime SE key without access control
// (no prompt, nothing stored) and releases it.
func SecureEnclaveAvailable() bool {
	tag := []byte("coffer-probe")
	pub := make([]byte, pointLen)
	var ref C.uintptr_t
	var dom C.int
	var code C.long
	rc := C.coffer_se_create(unsafe.Pointer(&tag[0]), C.int(len(tag)), 0, 0,
		(*C.uint8_t)(unsafe.Pointer(&pub[0])), &ref, &dom, &code)
	C.coffer_se_release(ref)
	return rc == 0
}

// Enroll creates the vault's Secure Enclave key (no prompt) and a
// per-vault peer point with no known discrete log (newPeerPoint); the
// handle carries the key's label, the peer point and the SE public key.
// Since nobody knows the peer point's scalar, ECDH(SE key, peer) can only
// be computed by the Secure Enclave.
func (b *SecureEnclave) Enroll(vaultID []byte) ([]byte, error) {
	peer, err := newPeerPoint(rand.Reader)
	if err != nil {
		return nil, err
	}
	return b.enroll(vaultID, peer)
}

// enroll is Enroll with the peer point given. Only the round-trip test
// passes a point whose scalar it knows (to check the SE's ECDH).
func (b *SecureEnclave) enroll(vaultID, peer []byte) ([]byte, error) {
	if len(vaultID) != vaultIDLen {
		return nil, fmt.Errorf("machw: enroll: vault id is %d bytes, want %d", len(vaultID), vaultIDLen)
	}
	if _, err := ecdh.P256().NewPublicKey(peer); err != nil {
		return nil, fmt.Errorf("machw: enroll: bad peer point: %w", err)
	}
	rnd := make([]byte, enrollIDLen)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	label := b.prefix + hex.EncodeToString(vaultID) + "-" + hex.EncodeToString(rnd)
	seSem <- struct{}{}
	defer func() { <-seSem }()

	kind := byte(kindPermanent)
	sePub, ref, err := seCreate(label, true)
	if err != nil && b.allowEphemeral && errors.Is(err, errMissingEntitlement) {
		kind = kindEphemeral
		sePub, ref, err = seCreate(label, false)
	}
	if err != nil {
		return nil, err
	}
	if kind == kindEphemeral {
		b.mu.Lock()
		b.ephem[label] = ref
		b.mu.Unlock()
	} else {
		C.coffer_se_release(ref)
	}
	h := seHandle{label: label, vaultID: bytes.Clone(vaultID), kind: kind, peer: bytes.Clone(peer), sePub: sePub}
	return h.encode(), nil
}

// seCreate creates an SE key with coffer's access control.
func seCreate(label string, permanent bool) (pub []byte, ref C.uintptr_t, err error) {
	tag := []byte(label)
	pub = make([]byte, pointLen)
	perm := C.int(0)
	if permanent {
		perm = 1
	}
	var dom C.int
	var code C.long
	switch rc := C.coffer_se_create(unsafe.Pointer(&tag[0]), C.int(len(tag)), perm, 1,
		(*C.uint8_t)(unsafe.Pointer(&pub[0])), &ref, &dom, &code); rc {
	case 0:
	case seBadPub:
		return nil, 0, fmt.Errorf("machw: create the Secure Enclave key: %w: its public key could not be exported", hw.ErrUnavailable)
	default:
		return nil, 0, osErr("create the Secure Enclave key", int(dom), int64(code), nil)
	}
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil {
		C.coffer_se_release(ref)
		return nil, 0, fmt.Errorf("machw: the Secure Enclave returned an invalid public key: %w", err)
	}
	return pub, ref, nil
}

// Secret computes ECDH(vault SE key, handle's peer point) — a Touch ID or
// password prompt showing hw.ComposePrompt(p, 512) — and returns
// HKDF-SHA256(shared, salt vaultID, info "coffer se secret v1"), 32 bytes.
// A missing key gives hw.ErrHardwareGone; a cancelled prompt hw.ErrDenied.
func (b *SecureEnclave) Secret(handle []byte, p hw.Prompt) ([]byte, error) {
	h, err := parseHandle(handle, b.prefix)
	if err != nil {
		return nil, err
	}
	reason := C.CString(promptText(p))
	defer C.free(unsafe.Pointer(reason))
	tag := []byte(h.label)
	shared := make([]byte, 32)
	defer secmem.Wipe(shared)
	var dom C.int
	var code C.long
	seSem <- struct{}{}
	// Under seSem, so Delete cannot release an ephemeral key in use.
	var ref C.uintptr_t
	if h.kind == kindEphemeral {
		b.mu.Lock()
		ref = b.ephem[h.label]
		b.mu.Unlock()
		if ref == 0 {
			<-seSem
			return nil, fmt.Errorf("machw: %w: the vault's Secure Enclave key was a process-lifetime development key", hw.ErrHardwareGone)
		}
	}
	rc := C.coffer_se_ecdh(unsafe.Pointer(&tag[0]), C.int(len(tag)),
		(*C.uint8_t)(unsafe.Pointer(&h.sePub[0])), (*C.uint8_t)(unsafe.Pointer(&h.peer[0])),
		ref, reason, (*C.uint8_t)(unsafe.Pointer(&shared[0])), &dom, &code)
	<-seSem
	if err := seResult("compute the Secure Enclave key agreement", rc, dom, code); err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, shared, h.vaultID, secretInfo, 32)
}

// Delete deletes the vault's SE key: only a key whose label carries the
// coffer prefix (checked on the handle) and whose public key is the
// handle's (checked on the key). A missing key gives hw.ErrHardwareGone.
// KeyID names the Secure Enclave key handle refers to: its label, the key
// Delete deletes. Handles with another peer point or public key can name
// the same key, so callers compare keys by KeyID, never by handle bytes
// (transfer's guard for the vault's own key, audit finding A-02).
func (b *SecureEnclave) KeyID(handle []byte) (string, error) {
	h, err := parseHandle(handle, b.prefix)
	if err != nil {
		return "", err
	}
	return h.label, nil
}

func (b *SecureEnclave) Delete(handle []byte) error {
	h, err := parseHandle(handle, b.prefix)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(h.label, VaultKeyPrefix) { // parseHandle guarantees it; belt and braces
		return fmt.Errorf("machw: refusing to delete key %q: not a coffer vault key", h.label)
	}
	if h.kind == kindEphemeral {
		seSem <- struct{}{}
		defer func() { <-seSem }()
		b.mu.Lock()
		ref, ok := b.ephem[h.label]
		delete(b.ephem, h.label)
		b.mu.Unlock()
		if !ok {
			return fmt.Errorf("machw: %w: the process-lifetime development key is already gone", hw.ErrHardwareGone)
		}
		C.coffer_se_release(ref)
		return nil
	}
	tag := []byte(h.label)
	var dom C.int
	var code C.long
	seSem <- struct{}{}
	rc := C.coffer_se_delete(unsafe.Pointer(&tag[0]), C.int(len(tag)),
		(*C.uint8_t)(unsafe.Pointer(&h.sePub[0])), &dom, &code)
	<-seSem
	return seResult("delete the Secure Enclave key", rc, dom, code)
}

func seResult(op string, rc C.int, dom C.int, code C.long) error {
	switch rc {
	case 0:
		return nil
	case seMismatch:
		return fmt.Errorf("machw: %s: %w: a key with the vault's label exists but is not the enrolled key; refusing it", op, hw.ErrHardwareGone)
	case seBadPub:
		return fmt.Errorf("machw: %s: %w: a key's public key could not be read", op, hw.ErrUnavailable)
	case seBadLen:
		return fmt.Errorf("machw: %s: the key agreement did not return 32 bytes", op)
	}
	return osErr(op, int(dom), int64(code), hw.ErrHardwareGone)
}

// seHandle is a parsed device-slot handle (see the file comment).
type seHandle struct {
	label   string
	vaultID []byte
	kind    byte
	peer    []byte // 65-byte uncompressed P-256 point
	sePub   []byte // 65-byte uncompressed P-256 point
}

func (h *seHandle) encode() []byte {
	var b strings.Builder
	b.WriteString(h.label)
	b.WriteByte(':')
	b.WriteByte(h.kind)
	b.WriteByte(':')
	b.WriteString(hex.EncodeToString(h.peer))
	b.WriteByte(':')
	b.WriteString(hex.EncodeToString(h.sePub))
	return []byte(b.String())
}

func handleLen(prefix string) int {
	// label ‖ ":" kind ":" ‖ peer hex ‖ ":" ‖ SE public key hex
	return len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen + 3 + 2*pointLen + 1 + 2*pointLen
}

// parseHandle strictly parses a device-slot handle (attacker-controlled
// header data): exact length, the prefix, lowercase hex everywhere, a
// known kind, and two valid P-256 points (crypto/ecdh rejects anything
// not on the curve, the point at infinity and compressed forms).
func parseHandle(raw []byte, prefix string) (*seHandle, error) {
	bad := func(why string) error { return fmt.Errorf("machw: bad device handle: %s", why) }
	want := handleLen(prefix)
	if len(raw) > hw.MaxHandleLen || len(raw) != want {
		return nil, bad(fmt.Sprintf("%d bytes, want %d", len(raw), want))
	}
	if !bytes.HasPrefix(raw, []byte(prefix)) {
		return nil, bad("not a coffer vault key")
	}
	rest := raw[len(prefix):]
	idHex := rest[:2*vaultIDLen]
	rest = rest[2*vaultIDLen:]
	if rest[0] != '-' || !lowerHex(idHex) || !lowerHex(rest[1:1+2*enrollIDLen]) {
		return nil, bad("malformed key label")
	}
	labelEnd := len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen
	rest = rest[1+2*enrollIDLen:]
	if rest[0] != ':' || rest[2] != ':' || rest[3+2*pointLen] != ':' {
		return nil, bad("malformed separators")
	}
	kind := rest[1]
	if kind != kindPermanent && kind != kindEphemeral {
		return nil, bad("unknown key kind")
	}
	peerHex := rest[3 : 3+2*pointLen]
	pubHex := rest[4+2*pointLen:]
	if !lowerHex(peerHex) || !lowerHex(pubHex) {
		return nil, bad("malformed points")
	}
	id := make([]byte, vaultIDLen)
	peer := make([]byte, pointLen)
	sePub := make([]byte, pointLen)
	for _, d := range []struct{ dst, src []byte }{{id, idHex}, {peer, peerHex}, {sePub, pubHex}} {
		if _, err := hex.Decode(d.dst, d.src); err != nil {
			return nil, bad("malformed hex")
		}
	}
	for _, pt := range [][]byte{peer, sePub} {
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil, bad("not a P-256 point")
		}
	}
	return &seHandle{label: string(raw[:labelEnd]), vaultID: id, kind: kind, peer: peer, sePub: sePub}, nil
}

func lowerHex(b []byte) bool {
	for _, c := range b {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return len(b) > 0
}
