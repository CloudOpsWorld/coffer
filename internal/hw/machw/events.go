//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// Lock events: the agent re-locks when the screen locks or the Mac is
// about to sleep.
//
// Where the notifications are delivered. NSDistributedNotificationCenter
// (developer.apple.com, Foundation): "Distributed notifications are
// delivered via a task's run loop ... For multithreaded applications
// running in macOS 10.3 and later, distributed notifications are always
// delivered to the main thread." In a Go program the main thread runs the
// Go scheduler, not a CFRunLoop, and a run loop on a goroutine locked to
// some other OS thread would never see com.apple.screenIsLocked. The
// NSWorkspace notification center is AppKit's and is driven from the main
// run loop too (NSWorkspaceWillSleepNotification: "To receive this
// notification, use [NSWorkspace's] notificationCenter"). So the watcher
// has three layers:
//
//  1. Sleep, any thread: IOKit IORegisterForSystemPower (IOKit/pwr_mgt),
//     its notification port on a private dispatch queue
//     (IONotificationPortSetDispatchQueue), so no run loop is needed.
//     kIOMessageSystemWillSleep → "sleep"; it and kIOMessageCanSystemSleep
//     are acknowledged with IOAllowPowerChange, as the documentation says
//     callers must (otherwise sleep is delayed by 30 s).
//  2. Screen lock, any thread: a goroutine polls
//     CGSessionCopyCurrentDictionary every lockPollInterval and emits
//     "screen-lock" when its "CGSSessionScreenIsLocked" entry turns true.
//     The key is undocumented (long used by lock-state tools); a missing
//     key reads as unlocked, so a change in macOS fails to "no re-lock"
//     (the agent's idle timeout still applies), never to a false lock loop.
//  3. The documented notifications: an observer for
//     com.apple.screenIsLocked on NSDistributedNotificationCenter and one
//     for NSWorkspaceWillSleepNotification on [[NSWorkspace
//     sharedWorkspace] notificationCenter], both registered with queue nil.
//     They fire only while the process's main thread runs a run loop:
//     RunMainLoop hosts it for a program whose main goroutine is locked to
//     the main thread (runtime.LockOSThread in an init function). Task 11
//     decides whether the agent does that; until then layers 1 and 2 carry
//     the events.
//
// Delivery into Go: the C side writes one byte ('L' lock, 'S' sleep) to
// the write end of a non-blocking pipe, under a mutex that Close also
// takes to mark the watcher stopped, so a late notification never blocks
// a system thread and never writes to a closed (or reused) descriptor. A
// goroutine reads the pipe and does a non-blocking send on the channel
// (one pending event is enough to re-lock). No //export, so every preamble
// may keep its definitions.
//
// Spoofing: any process of the user can post com.apple.screenIsLocked;
// the worst outcome is a re-lock (fail safe).

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <IOKit/IOMessage.h>
#include <CoreGraphics/CoreGraphics.h>

// One watcher. Kept as a plain C struct (ObjC objects are held as
// CFBridgingRetain'd void *, since ARC objects cannot live in C structs).
// It is never freed: a notification block may still hold it after Close.
typedef struct {
	pthread_mutex_t mu;
	int fd;                 // pipe write end; -1 once stopped
	io_connect_t root;      // IORegisterForSystemPower's root port
	IONotificationPortRef port;
	io_object_t notifier;
	void *queue;            // dispatch_queue_t
	void *obsLock;          // distributed-center observer token
	void *obsSleep;         // NSWorkspace observer token
} coffer_ev;

static void coffer_ev_emit(coffer_ev *e, char c) {
	pthread_mutex_lock(&e->mu);
	if (e->fd >= 0) {
		ssize_t r = write(e->fd, &c, 1); // non-blocking; a full pipe drops it
		(void)r;
	}
	pthread_mutex_unlock(&e->mu);
}

static void coffer_ev_power(void *refcon, io_service_t service, natural_t type, void *arg) {
	coffer_ev *e = (coffer_ev *)refcon;
	switch (type) {
	case kIOMessageCanSystemSleep:
		IOAllowPowerChange(e->root, (long)arg);
		break;
	case kIOMessageSystemWillSleep:
		coffer_ev_emit(e, 'S');
		IOAllowPowerChange(e->root, (long)arg);
		break;
	default:
		break; // WillNotSleep / WillPowerOn / HasPoweredOn: must not be acknowledged
	}
}

// coffer_ev_start registers every source, writing events to fd. It returns
// the watcher (0 on failure, *why: 1 = IORegisterForSystemPower,
// 2 = allocation).
static uintptr_t coffer_ev_start(int fd, int *why) {
	@autoreleasepool {
		*why = 0;
		coffer_ev *e = calloc(1, sizeof(coffer_ev));
		if (e == NULL) {
			*why = 2;
			return 0;
		}
		pthread_mutex_init(&e->mu, NULL);
		e->fd = fd;
		e->root = IORegisterForSystemPower(e, &e->port, coffer_ev_power, &e->notifier);
		if (e->root == MACH_PORT_NULL) {
			pthread_mutex_destroy(&e->mu);
			free(e);
			*why = 1;
			return 0;
		}
		dispatch_queue_t q = dispatch_queue_create("coffer.machw.power", DISPATCH_QUEUE_SERIAL);
		e->queue = (void *)CFBridgingRetain(q);
		// Enabled only now that e->root is set: the callback uses it.
		IONotificationPortSetDispatchQueue(e->port, q);

		id o1 = [[NSDistributedNotificationCenter defaultCenter]
			addObserverForName:@"com.apple.screenIsLocked"
			            object:nil
			             queue:nil
			        usingBlock:^(NSNotification *n) {
				coffer_ev_emit(e, 'L');
			}];
		e->obsLock = (void *)CFBridgingRetain(o1);
		id o2 = [[[NSWorkspace sharedWorkspace] notificationCenter]
			addObserverForName:NSWorkspaceWillSleepNotification
			            object:nil
			             queue:nil
			        usingBlock:^(NSNotification *n) {
				coffer_ev_emit(e, 'S');
			}];
		e->obsSleep = (void *)CFBridgingRetain(o2);
		return (uintptr_t)e;
	}
}

// coffer_ev_stop marks the watcher stopped (no more writes to its fd) and
// unregisters every source. The caller closes the fd afterwards.
static void coffer_ev_stop(uintptr_t h) {
	@autoreleasepool {
		coffer_ev *e = (coffer_ev *)h;
		pthread_mutex_lock(&e->mu);
		e->fd = -1;
		pthread_mutex_unlock(&e->mu);
		if (e->obsLock != NULL) {
			id o = CFBridgingRelease(e->obsLock);
			[[NSDistributedNotificationCenter defaultCenter] removeObserver:o];
			e->obsLock = NULL;
		}
		if (e->obsSleep != NULL) {
			id o = CFBridgingRelease(e->obsSleep);
			[[[NSWorkspace sharedWorkspace] notificationCenter] removeObserver:o];
			e->obsSleep = NULL;
		}
		// Order per IORegisterForSystemPower's documentation: deregister,
		// then destroy the port (closing the root connection in between,
		// as Apple's QA1340 sample does). Draining the queue first lets a
		// callback in flight finish with a valid root port. The queue is
		// released only after the port that delivers to it is destroyed
		// (audit E-12). Its +1 reference (CFBridgingRetain in
		// coffer_ev_start) is dropped by hand with CFRelease, not handed to
		// ARC: an ARC local's lifetime is imprecise, so the optimizer could
		// release it right after its last use, before the port is gone.
		IODeregisterForSystemPower(&e->notifier);
		void *qref = e->queue;
		e->queue = NULL;
		if (qref != NULL) {
			dispatch_sync((__bridge dispatch_queue_t)qref, ^{});
		}
		IOServiceClose(e->root);
		IONotificationPortDestroy(e->port);
		e->port = NULL;
		if (qref != NULL) {
			CFRelease(qref);
		}
	}
}

// coffer_ev_screen_locked: 1 locked, 0 not (or unknown key), -1 no GUI
// session (CGSessionCopyCurrentDictionary returned NULL).
static int coffer_ev_screen_locked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (d == NULL) {
		return -1;
	}
	int locked = 0;
	CFTypeRef v = CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (v != NULL) {
		if (CFGetTypeID(v) == CFBooleanGetTypeID()) {
			locked = CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0;
		} else if (CFGetTypeID(v) == CFNumberGetTypeID()) {
			int x = 0;
			if (CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &x)) {
				locked = x != 0;
			}
		}
	}
	CFRelease(d);
	return locked;
}

// coffer_ev_run_main runs the main thread's run loop forever, so the
// distributed and NSWorkspace notifications (main-thread delivery) are
// received. 1 if not called on the main thread.
static int coffer_ev_run_main(void) {
	if (!pthread_main_np()) {
		return 1;
	}
	// A timer keeps the run loop from returning at once for want of sources.
	CFRunLoopTimerRef t = CFRunLoopTimerCreateWithHandler(kCFAllocatorDefault,
		CFAbsoluteTimeGetCurrent() + 3600, 3600, 0, 0, ^(CFRunLoopTimerRef x) {});
	CFRunLoopAddTimer(CFRunLoopGetCurrent(), t, kCFRunLoopCommonModes);
	CFRelease(t);
	for (;;) {
		@autoreleasepool {
			CFRunLoopRunInMode(kCFRunLoopDefaultMode, 3600, false);
		}
	}
	return 0;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// Lock events (the same strings as linuxhw and winhw).
const (
	EventScreenLock = "screen-lock"
	EventSleep      = "sleep"
)

const (
	eventQueue       = 4
	lockPollInterval = 2 * time.Second
	// closeWait bounds how long Close waits for the watcher's goroutines.
	closeWait = 5 * time.Second
)

// decodeEvent maps a byte from the C side to a lock event ("" for none).
func decodeEvent(b byte) string {
	switch b {
	case 'L':
		return EventScreenLock
	case 'S':
		return EventSleep
	}
	return ""
}

// EventWatch is a running lock-event watcher.
type EventWatch struct {
	ch   chan string
	h    C.uintptr_t
	r    *os.File
	wfd  int
	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// LockEvents starts a watcher for the life of the process and returns its
// channel: EventScreenLock when the screen locks, EventSleep before the Mac
// sleeps. Use WatchLockEvents for a watcher that can be closed.
func LockEvents() (<-chan string, error) {
	w, err := WatchLockEvents()
	if err != nil {
		return nil, err
	}
	return w.C(), nil
}

// WatchLockEvents starts a lock-event watcher (see the file comment).
func WatchLockEvents() (*EventWatch, error) {
	// darwin has no pipe2: create the pipe and mark both ends close-on-exec
	// under syscall.ForkLock (read side, as os.Pipe does), so a child that
	// another goroutine forks in between cannot inherit the write end
	// (audit E-11).
	var p [2]int
	syscall.ForkLock.RLock()
	err := syscall.Pipe(p[:])
	if err == nil {
		syscall.CloseOnExec(p[0])
		syscall.CloseOnExec(p[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("machw: lock events: pipe: %w", err)
	}
	// Both ends non-blocking: the write end so a full pipe never blocks a
	// system thread, the read end so os.NewFile makes it pollable and Close
	// can interrupt a pending Read.
	for _, fd := range p {
		if err := syscall.SetNonblock(fd, true); err != nil {
			syscall.Close(p[0])
			syscall.Close(p[1])
			return nil, fmt.Errorf("machw: lock events: %w", err)
		}
	}
	var why C.int
	h := C.coffer_ev_start(C.int(p[1]), &why)
	if h == 0 {
		syscall.Close(p[0])
		syscall.Close(p[1])
		if why == 1 {
			return nil, errors.New("machw: lock events: IORegisterForSystemPower failed")
		}
		return nil, errors.New("machw: lock events: out of memory")
	}
	w := &EventWatch{
		ch:   make(chan string, eventQueue),
		h:    h,
		r:    os.NewFile(uintptr(p[0]), "coffer-lock-events"),
		wfd:  p[1],
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); w.readPipe() }()
	go func() { defer wg.Done(); w.pollLock() }()
	go func() {
		wg.Wait()
		close(w.ch)
		close(w.done)
	}()
	return w, nil
}

// C returns the event channel. It is closed after Close.
func (w *EventWatch) C() <-chan string { return w.ch }

// Close unregisters every source, ends the goroutines and closes the
// channel. It is idempotent. The read end is closed too, so the reader
// stops even if some other process still holds the write end; Close waits
// at most closeWait for the goroutines.
func (w *EventWatch) Close() error {
	w.once.Do(func() {
		C.coffer_ev_stop(w.h) // no C write to wfd after this returns
		close(w.stop)
		syscall.Close(w.wfd) // the reader sees EOF
		w.r.Close()          // or, if the write end leaked, ErrClosed
	})
	select {
	case <-w.done:
		return nil
	case <-time.After(closeWait):
		return errors.New("machw: the lock-event watcher did not stop")
	}
}

func (w *EventWatch) emit(ev string) {
	select {
	case w.ch <- ev:
	default: // one pending event is enough to re-lock
	}
}

func (w *EventWatch) readPipe() {
	defer w.r.Close()
	buf := make([]byte, 16)
	for {
		n, err := w.r.Read(buf)
		for _, b := range buf[:n] {
			if ev := decodeEvent(b); ev != "" {
				w.emit(ev)
			}
		}
		if err != nil {
			return
		}
	}
}

// pollLock emits EventScreenLock on each unlocked → locked transition of
// the session's CGSSessionScreenIsLocked.
func (w *EventWatch) pollLock() {
	t := time.NewTicker(lockPollInterval)
	defer t.Stop()
	was := C.coffer_ev_screen_locked() == 1
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
		}
		now := C.coffer_ev_screen_locked() == 1
		if now && !was {
			w.emit(EventScreenLock)
		}
		was = now
	}
}

// RunMainLoop runs the process main thread's run loop forever, so the
// documented notifications (com.apple.screenIsLocked, which macOS delivers
// only to the main thread, and NSWorkspaceWillSleepNotification) reach the
// watchers. It must be called from the main goroutine of a program that
// locked it to the main thread in an init function (runtime.LockOSThread);
// it then never returns. Otherwise it returns an error at once.
func RunMainLoop() error {
	if C.coffer_ev_run_main() != 0 {
		return errors.New("machw: RunMainLoop must be called on the process main thread (runtime.LockOSThread in init)")
	}
	return nil
}
