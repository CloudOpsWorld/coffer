//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// The macOS machine rollback counter (hw.Counter v2, ruling R20).
//
// It is a generic-password Keychain item, service "coffer-counter",
// account "machine", whose data is a package storectr counter store: the
// value and a random store id that vault headers name
// ("keychain:<16 hex>"; items written before store ids hold magic ‖
// uint64 and are migrated). Anything else stored there is refused, not
// reset; a recovery-key restore (`coffer restore --force`) may move an
// unreadable item aside (renaming its account to
// "machine.unreadable-<time>", never deleting it) and start a new store
// (final-review C1).
//
// Keychain. The item lives in the user's login (file-based) keychain:
// no kSecUseDataProtectionKeychain, because the data protection keychain
// needs an entitlement an unsigned build does not have, and moving the
// counter between keychains when Plan 3 signs coffer would reset it. The
// legacy keychain's per-item ACL trusts the creating executable; an
// unsigned binary changes identity on every rebuild, so a rebuilt coffer
// gets the system "coffer wants to use your confidential information"
// dialog once (Always Allow). The signed app (stable designated
// requirement) will not.
//
// Strength. StrengthSoftware: a Keychain value is not hardware-monotonic.
// Any process running as the user can read and rewrite the item (after the
// ACL dialog, or silently if it is the trusted executable), or restore an
// older keychain file from a backup. This is the limitations-doc entry
// "macOS counter not hardware-monotonic".
//
// Apple documentation relied on: SecItemCopyMatching / SecItemAdd /
// SecItemUpdate with kSecClassGenericPassword, kSecAttrService,
// kSecAttrAccount, kSecReturnData, kSecMatchLimitOne, kSecValueData;
// errSecItemNotFound (-25300) for a missing item.

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

static NSDictionary *coffer_kc_base(const char *svc, const char *acct) {
	return @{
		(__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService : [NSString stringWithUTF8String:svc],
		(__bridge id)kSecAttrAccount : [NSString stringWithUTF8String:acct],
	};
}

// coffer_kc_get copies the item's data into out (cap bytes). 0: ok, *n
// set; 1: OSStatus in *st (errSecItemNotFound if missing); 2: not data;
// 3: larger than cap (*n = its size).
static int coffer_kc_get(const char *svc, const char *acct, uint8_t *out, int cap, int *n, int *st) {
	@autoreleasepool {
		*n = 0;
		*st = 0;
		NSMutableDictionary *q = [coffer_kc_base(svc, acct) mutableCopy];
		q[(__bridge id)kSecReturnData] = @YES;
		q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
		CFTypeRef res = NULL;
		OSStatus s = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
		if (s != errSecSuccess) {
			*st = (int)s;
			return 1;
		}
		id obj = CFBridgingRelease(res);
		if (![obj isKindOfClass:[NSData class]]) {
			return 2;
		}
		NSData *d = (NSData *)obj;
		if (d.length > (NSUInteger)cap) {
			*n = (int)d.length;
			return 3;
		}
		memcpy(out, d.bytes, d.length);
		*n = (int)d.length;
		return 0;
	}
}

// coffer_kc_put stores val: SecItemUpdate if exists, else SecItemAdd
// (which fails with errSecDuplicateItem if another writer raced us).
static int coffer_kc_put(const char *svc, const char *acct, const uint8_t *val, int n, int exists) {
	@autoreleasepool {
		NSData *v = [NSData dataWithBytes:val length:(NSUInteger)n];
		OSStatus s;
		if (exists) {
			s = SecItemUpdate((__bridge CFDictionaryRef)coffer_kc_base(svc, acct),
			                  (__bridge CFDictionaryRef) @{(__bridge id)kSecValueData : v});
		} else {
			NSMutableDictionary *a = [coffer_kc_base(svc, acct) mutableCopy];
			a[(__bridge id)kSecValueData] = v;
			a[(__bridge id)kSecAttrLabel] = [NSString stringWithUTF8String:svc];
			a[(__bridge id)kSecAttrDescription] = @"coffer rollback counter";
			s = SecItemAdd((__bridge CFDictionaryRef)a, NULL);
		}
		return (int)s;
	}
}

// coffer_kc_rename moves the item to account newAcct (SecItemUpdate of
// kSecAttrAccount; the data is left as it is).
static int coffer_kc_rename(const char *svc, const char *acct, const char *newAcct) {
	@autoreleasepool {
		return (int)SecItemUpdate((__bridge CFDictionaryRef)coffer_kc_base(svc, acct),
		                          (__bridge CFDictionaryRef) @{(__bridge id)kSecAttrAccount : [NSString stringWithUTF8String:newAcct]});
	}
}

// coffer_kc_delete deletes the item (tests clean up their own item).
static int coffer_kc_delete(const char *svc, const char *acct) {
	@autoreleasepool {
		return (int)SecItemDelete((__bridge CFDictionaryRef)coffer_kc_base(svc, acct));
	}
}
*/
import "C"

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"coffer/internal/hw"
	"coffer/internal/hw/storectr"
)

const (
	counterService = "coffer-counter"
	counterAccount = "machine"
	maxCounterItem = 256 // anything larger is not ours
)

// keychainStore is the storectr.Store of the Keychain counter item.
type keychainStore struct{ service, account string }

// Get returns the item's data (found false if there is no item). An item
// that is too large or holds no data is unreadable for good
// (storectr.UnreadableError, matching hw.ErrHardwareGone); another
// Keychain error is returned as it is.
func (k keychainStore) Get() ([]byte, bool, error) {
	svc, acct := C.CString(k.service), C.CString(k.account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	buf := make([]byte, maxCounterItem)
	var n, st C.int
	switch rc := C.coffer_kc_get(svc, acct, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.int(len(buf)), &n, &st); rc {
	case 0:
		return buf[:n], true, nil
	case 1:
		if st == errSecItemNotFound {
			return nil, false, nil
		}
		return nil, false, osErr("read the Keychain counter", domOSStatus, int64(st), nil)
	case 3:
		return nil, false, &storectr.UnreadableError{Family: "keychain", Why: fmt.Sprintf("the item holds %d bytes; not a coffer counter", int(n))}
	default:
		return nil, false, &storectr.UnreadableError{Family: "keychain", Why: "the item holds no data"}
	}
}

func (k keychainStore) Put(v []byte, exists bool) error {
	if len(v) == 0 {
		return errors.New("machw: refusing to store an empty Keychain counter")
	}
	svc, acct := C.CString(k.service), C.CString(k.account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	ex := C.int(0)
	if exists {
		ex = 1
	}
	if st := C.coffer_kc_put(svc, acct, (*C.uint8_t)(unsafe.Pointer(&v[0])), C.int(len(v)), ex); st != 0 {
		return osErr("write the Keychain counter", domOSStatus, int64(st), nil)
	}
	return nil
}

// asideAccount is the account a moved-aside counter item gets:
// "<account>.unreadable-<UTC time to the nanosecond>", as winhw names its
// file, so two moves within one second do not collide (audit E-14).
func asideAccount(account string, now time.Time) string {
	return account + ".unreadable-" + now.UTC().Format("20060102T150405.000000000Z")
}

// MoveAside renames the item's account to "<account>.unreadable-<UTC
// time>" (kept, never deleted) and returns a description of it.
func (k keychainStore) MoveAside() (string, error) {
	newAcct := asideAccount(k.account, time.Now())
	svc, acct, na := C.CString(k.service), C.CString(k.account), C.CString(newAcct)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	defer C.free(unsafe.Pointer(na))
	switch st := C.coffer_kc_rename(svc, acct, na); {
	case st == errSecItemNotFound:
		return "", nil
	case st != 0:
		return "", osErr("move the Keychain counter aside", domOSStatus, int64(st), nil)
	}
	return fmt.Sprintf("Keychain item %q account %q", k.service, newAcct), nil
}

func (k keychainStore) delete() error {
	svc, acct := C.CString(k.service), C.CString(k.account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	if st := C.coffer_kc_delete(svc, acct); st != 0 && st != errSecItemNotFound {
		return osErr("delete the Keychain counter", domOSStatus, int64(st), nil)
	}
	return nil
}

// NewKeychainCounter returns the macOS machine counter: the generic-password
// item "coffer-counter" in the login keychain, StrengthSoftware (see the
// file comment), a storectr counter family of kind "keychain". Creating it
// touches nothing.
//
// Precondition (as for the soft and DPAPI counters): Increment is a
// read-modify-write and is only safe while the caller holds store.Lock on
// the vault path (the vault does on every save).
func NewKeychainCounter() hw.Counter {
	return newCounter(keychainStore{service: counterService, account: counterAccount})
}

func newCounter(st storectr.Store) *storectr.Counter {
	return storectr.New("keychain", st, hw.StrengthSoftware)
}
