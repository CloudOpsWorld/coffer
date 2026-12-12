//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

// Package machw is coffer's macOS hardware (cgo; the only cgo in coffer,
// built only with `darwin && cgo`; a CGO_ENABLED=0 macOS build falls back
// to package soft):
//
//   - SecureEnclave (backend "macos-se"): a per-vault Secure Enclave P-256
//     key whose access control is privateKeyUsage | (biometryAny OR
//     devicePasscode); the device secret is ECDH(SE key, per-vault
//     ephemeral public point in the handle) → HKDF (se.m.go).
//   - LAPresence: LocalAuthentication deviceOwnerAuthentication (Touch ID
//     or the login password) (la.go).
//   - KeychainCounter: the machine rollback counter in a generic-password
//     Keychain item, StrengthSoftware (keychain.go).
//   - Lock events: screen lock and sleep (events.go).
//
// The Objective-C lives in the cgo preambles (compiled with -x objective-c
// -fobjc-arc); every C helper is static to its file. Object handles cross
// into Go only as uintptr_t, never as CF/ObjC pointer types (cgo would map
// some *Ref types to uintptr and others to pointers; one rule avoids both).
//
// Signing modes. Persistent Secure Enclave keys live in the data
// protection keychain, which needs an application-identifier /
// keychain-access-groups entitlement, i.e. the signed .app of Plan 3.
// Until then coffer runs in "ephemeral dev" mode (Mode): no keychain access
// group is ever set, a permanent SE key is still attempted (and kept where
// the OS allows it), and if the OS refuses it for lack of an entitlement
// (errSecMissingEntitlement, -34018) Enroll fails with hw.ErrUnavailable
// rather than handing the vault a key that dies with the process.
package machw

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Security -framework LocalAuthentication -framework Foundation -framework AppKit -framework IOKit -framework CoreGraphics
#include <stdint.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <Security/SecTask.h>

// coffer_mode_entitled reports whether this process carries a
// keychain-access-groups or application-identifier entitlement
// (SecTaskCopyValueForEntitlement on SecTaskCreateFromSelf; both are public
// macOS API in Security/SecTask.h). Reading entitlements never prompts.
static int coffer_mode_entitled(void) {
	SecTaskRef t = SecTaskCreateFromSelf(kCFAllocatorDefault);
	if (t == NULL) {
		return 0;
	}
	int ok = 0;
	CFStringRef names[] = {
		CFSTR("keychain-access-groups"),
		CFSTR("com.apple.application-identifier"),
		CFSTR("application-identifier"),
	};
	for (int i = 0; i < 3 && !ok; i++) {
		CFTypeRef v = SecTaskCopyValueForEntitlement(t, names[i], NULL);
		if (v != NULL) {
			ok = 1;
			CFRelease(v);
		}
	}
	CFRelease(t);
	return ok;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"

	"coffer/internal/hw"
)

// Signing modes reported by Mode.
const (
	// ModeSigned: the process has a keychain entitlement (the signed
	// coffer.app of Plan 3); persistent Secure Enclave keys are expected
	// to work.
	ModeSigned = "signed"
	// ModeEphemeralDev: an unsigned or ad-hoc-signed build (go build, go
	// test). No keychain access group is set; persistent SE keys work
	// only where the OS allows them without an entitlement.
	ModeEphemeralDev = "ephemeral-dev"
)

var (
	modeOnce sync.Once
	mode     string
)

// Mode reports the signing mode of this process (ModeSigned or
// ModeEphemeralDev). It reads the process's own entitlements and never
// prompts.
func Mode() string {
	modeOnce.Do(func() {
		if C.coffer_mode_entitled() != 0 {
			mode = ModeSigned
		} else {
			mode = ModeEphemeralDev
		}
	})
	return mode
}

// maxPromptUTF16 is the LocalAuthentication reason limit of the global
// constraints (512 UTF-16 units).
const maxPromptUTF16 = 512

// promptText is the LocalAuthentication reason: hw.ComposePrompt within
// 512 UTF-16 units (Reason and Requester always kept, only the Item cut).
// It is never empty (it starts "coffer: "), which matters because
// evaluatePolicy raises an exception on an empty reason.
func promptText(p hw.Prompt) string { return hw.ComposePrompt(p, maxPromptUTF16) }

// Error domains reported by the C helpers (COFFER_DOM_* in the preambles).
const (
	domOther    = 0
	domOSStatus = 1 // NSOSStatusErrorDomain / kCFErrorDomainOSStatus, or a bare OSStatus
	domLA       = 2 // LAErrorDomain "com.apple.LocalAuthentication"
	domTK       = 3 // TKErrorDomain "CryptoTokenKit"
)

// OSStatus values (Security/SecBase.h, MacErrors.h).
const (
	errSecUserCanceled          = -128
	errSecAuthFailed            = -25293
	errSecNoSuchKeychain        = -25294
	errSecNotAvailable          = -25291
	errSecDuplicateItem         = -25299
	errSecItemNotFound          = -25300
	errSecInteractionNotAllowed = -25308
	errSecMissingEntitlement    = -34018
)

// LAError codes (LocalAuthentication/LAError.h).
const (
	laAuthenticationFailed = -1
	laUserCancel           = -2
	laUserFallback         = -3
	laSystemCancel         = -4
	laAppCancel            = -9
)

// TKError codes (CryptoTokenKit/TKError.h).
const (
	tkCanceledByUser       = -4
	tkAuthenticationFailed = -5
	tkObjectNotFound       = -6
)

// errMissingEntitlement marks errSecMissingEntitlement (the unsigned-build
// refusal of persistent SE keys), alongside hw.ErrUnavailable.
var errMissingEntitlement = errors.New("machw: the keychain refused this unsigned build (errSecMissingEntitlement); persistent Secure Enclave keys need the signed coffer.app (Plan 3)")

func domName(dom int) string {
	switch dom {
	case domOSStatus:
		return "OSStatus"
	case domLA:
		return "LAError"
	case domTK:
		return "TKError"
	}
	return "error"
}

// osErr maps an error reported by Security / LocalAuthentication /
// CryptoTokenKit to the hw sentinels: a user cancel or failed
// authentication is hw.ErrDenied; a missing item is notFound (the caller
// decides: hw.ErrHardwareGone for a device key); everything else is
// hw.ErrUnavailable. The same cancel can arrive in any of the three
// domains depending on which layer raised it, so all three are mapped.
func osErr(op string, dom int, code int64, notFound error) error {
	var sentinel error = hw.ErrUnavailable
	switch dom {
	case domOSStatus:
		switch code {
		case errSecUserCanceled, errSecAuthFailed:
			sentinel = hw.ErrDenied
		case errSecItemNotFound:
			if notFound != nil {
				sentinel = notFound
			}
		case errSecMissingEntitlement:
			return fmt.Errorf("machw: %s: %w: %w", op, hw.ErrUnavailable, errMissingEntitlement)
		}
	case domLA:
		switch code {
		case laAuthenticationFailed, laUserCancel, laUserFallback, laSystemCancel, laAppCancel:
			sentinel = hw.ErrDenied
		}
	case domTK:
		switch code {
		case tkCanceledByUser, tkAuthenticationFailed:
			sentinel = hw.ErrDenied
		case tkObjectNotFound:
			if notFound != nil {
				sentinel = notFound
			}
		}
	}
	return fmt.Errorf("machw: %s: %w (%s %d)", op, sentinel, domName(dom), code)
}
