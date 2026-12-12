//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// LocalAuthentication presence.
//
// Apple documentation relied on (developer.apple.com, LocalAuthentication):
//   - LAContext evaluatePolicy:localizedReason:reply: with
//     LAPolicyDeviceOwnerAuthentication: biometry, or the user's password
//     when biometry is unavailable, not enrolled or locked out. The reply
//     block runs on a private queue, so the cgo call waits on a dispatch
//     semaphore (never on the main thread). The reason must be non-empty.
//   - canEvaluatePolicy:error: to report "unavailable" up front.
//   - LAContext invalidate: "Invalidates the context", cancelling a
//     pending evaluation, whose reply then gets LAErrorAppCancel. That is
//     how ctx cancellation reaches the dialog.
//   - touchIDAuthenticationAllowableReuseDuration = 0: no reuse of an
//     earlier Touch ID unlock; every Confirm asks.
//   - LAError codes: userCancel -2, systemCancel -4, appCancel -9,
//     authenticationFailed -1, userFallback -3 (denied); passcodeNotSet -5,
//     biometryNotAvailable -6, biometryNotEnrolled -7, biometryLockout -8,
//     invalidContext -10, notInteractive -1004 (unavailable).

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#include <stdint.h>
#include <stdlib.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

#define COFFER_DOM_OTHER 0
#define COFFER_DOM_OSSTATUS 1
#define COFFER_DOM_LA 2

static void coffer_la_nserr(NSError *e, int *dom, long *code) {
	*dom = COFFER_DOM_OTHER;
	*code = 0;
	if (e == nil) {
		return;
	}
	*code = (long)e.code;
	if ([e.domain isEqualToString:LAErrorDomain]) {
		*dom = COFFER_DOM_LA;
	} else if ([e.domain isEqualToString:NSOSStatusErrorDomain]) {
		*dom = COFFER_DOM_OSSTATUS;
	}
}

// coffer_la_new returns a +1 LAContext as an opaque handle (0 on failure).
static uintptr_t coffer_la_new(void) {
	@autoreleasepool {
		LAContext *c = [[LAContext alloc] init];
		if (c == nil) {
			return 0;
		}
		c.touchIDAuthenticationAllowableReuseDuration = 0;
		return (uintptr_t)CFBridgingRetain(c);
	}
}

static void coffer_la_free(uintptr_t h) {
	if (h != 0) {
		CFRelease((CFTypeRef)h);
	}
}

// coffer_la_invalidate cancels a pending evaluation (any thread).
static void coffer_la_invalidate(uintptr_t h) {
	@autoreleasepool {
		LAContext *c = (__bridge LAContext *)(void *)h;
		[c invalidate];
	}
}

// coffer_la_can: 0 if deviceOwnerAuthentication can be evaluated.
static int coffer_la_can(uintptr_t h, int *dom, long *code) {
	@autoreleasepool {
		LAContext *c = (__bridge LAContext *)(void *)h;
		NSError *e = nil;
		if ([c canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&e]) {
			*dom = COFFER_DOM_OTHER;
			*code = 0;
			return 0;
		}
		coffer_la_nserr(e, dom, code);
		return 1;
	}
}

// coffer_la_evaluate shows the dialog and blocks until it is answered or
// the context is invalidated. 0: authenticated; 1: error in *dom/*code;
// 2: the reason is empty or not UTF-8.
static int coffer_la_evaluate(uintptr_t h, const char *reason, int *dom, long *code) {
	@autoreleasepool {
		*dom = COFFER_DOM_OTHER;
		*code = 0;
		LAContext *c = (__bridge LAContext *)(void *)h;
		NSString *r = [NSString stringWithUTF8String:reason];
		if (r == nil || r.length == 0) {
			return 2;
		}
		dispatch_semaphore_t sem = dispatch_semaphore_create(0);
		__block BOOL ok = NO;
		__block int edom = COFFER_DOM_OTHER;
		__block long ecode = 0;
		[c evaluatePolicy:LAPolicyDeviceOwnerAuthentication
		  localizedReason:r
		            reply:^(BOOL success, NSError *error) {
			ok = success;
			if (!success) {
				int d = COFFER_DOM_OTHER;
				long k = 0;
				coffer_la_nserr(error, &d, &k);
				edom = d;
				ecode = k;
			}
			dispatch_semaphore_signal(sem);
		}];
		dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
		*dom = edom;
		*code = ecode;
		return ok ? 0 : 1;
	}
}
*/
import "C"

import (
	"context"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"coffer/internal/hw"
)

// laSem serialises LocalAuthentication dialogs of this process.
var laSem = make(chan struct{}, 1)

// laCancelGrace bounds how long Confirm waits, after ctx ends and the
// context is invalidated, for the dialog's reply before returning anyway.
const laCancelGrace = 5 * time.Second

// LAPresence is the LocalAuthentication presence (hw.Presence).
type LAPresence struct{}

// NewLAPresence returns the LocalAuthentication presence. Creating it does
// nothing; Confirm reports hw.ErrUnavailable when the Mac cannot
// authenticate its owner (no password set, no GUI session).
func NewLAPresence() hw.Presence { return LAPresence{} }

// Confirm shows the Touch ID / password dialog with the reason
// "coffer: <Reason> <Item> for <Requester>" (hw.ComposePrompt, 512 UTF-16
// units). A cancelled or failed authentication gives hw.ErrDenied; no
// usable authentication hw.ErrUnavailable. If ctx ends first the dialog is
// dismissed ([LAContext invalidate]) and Confirm returns ctx.Err().
func (LAPresence) Confirm(ctx context.Context, p hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case laSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	release := true
	defer func() {
		if release {
			<-laSem
		}
	}()

	h := C.coffer_la_new()
	if h == 0 {
		return fmt.Errorf("machw: %w: cannot create a LocalAuthentication context", hw.ErrUnavailable)
	}
	var dom C.int
	var code C.long
	if C.coffer_la_can(h, &dom, &code) != 0 {
		C.coffer_la_free(h)
		return osErr("check LocalAuthentication", int(dom), int64(code), nil)
	}

	// The evaluating goroutine owns h and reason and frees them when the
	// dialog has returned; mu/finished stop Confirm from invalidating a
	// context that is already freed.
	var (
		mu       sync.Mutex
		finished bool
	)
	reason := C.CString(promptText(p))
	type result struct {
		rc   C.int
		dom  C.int
		code C.long
	}
	done := make(chan result, 1)
	go func() {
		var r result
		r.rc = C.coffer_la_evaluate(h, reason, &r.dom, &r.code)
		mu.Lock()
		finished = true
		C.coffer_la_free(h)
		mu.Unlock()
		C.free(unsafe.Pointer(reason))
		done <- r
	}()

	select {
	case r := <-done:
		return laResult(r.rc, r.dom, r.code)
	case <-ctx.Done():
		mu.Lock()
		if !finished {
			C.coffer_la_invalidate(h)
		}
		mu.Unlock()
		t := time.NewTimer(laCancelGrace)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
			// The dialog did not return; let it release laSem itself.
			release = false
			go func() { <-done; <-laSem }()
		}
		return ctx.Err()
	}
}

func laResult(rc, dom C.int, code C.long) error {
	switch rc {
	case 0:
		return nil
	case 2:
		return fmt.Errorf("machw: %w: empty LocalAuthentication reason", hw.ErrUnavailable)
	}
	return osErr("LocalAuthentication", int(dom), int64(code), nil)
}
