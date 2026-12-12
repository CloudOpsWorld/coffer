//go:build windows

package winhw

// The event tests create a real (hidden, never shown) watcher window and
// post synthetic WM_WTSSESSION_CHANGE / WM_POWERBROADCAST messages to it
// through the test hook. No prompt, no hardware, nothing is locked.

import (
	"testing"
	"time"
)

func TestDecodeEvent(t *testing.T) {
	cases := []struct {
		msg    uint32
		wParam uintptr
		want   string
	}{
		{wmWTSSessionChange, wtsSessionLock, EventScreenLock},
		{wmWTSSessionChange, wtsSessionUnlock, ""},
		{wmWTSSessionChange, 0x1, ""}, // WTS_CONSOLE_CONNECT
		{wmPowerBroadcast, pbtAPMSuspend, EventSleep},
		{wmPowerBroadcast, 0x7, ""},  // PBT_APMRESUMESUSPEND
		{wmPowerBroadcast, 0x12, ""}, // PBT_APMRESUMEAUTOMATIC
		{wmPowerBroadcast, 0x8013, ""},
		{0x0010, wtsSessionLock, ""}, // WM_CLOSE with a lock-looking wParam
		{0x0001, pbtAPMSuspend, ""},  // WM_CREATE
	}
	for _, c := range cases {
		if got := decodeEvent(c.msg, c.wParam); got != c.want {
			t.Errorf("decodeEvent(0x%X, 0x%X) = %q, want %q", c.msg, c.wParam, got, c.want)
		}
	}
}

func recv(t *testing.T, ch <-chan string) (string, bool) {
	t.Helper()
	select {
	case ev, ok := <-ch:
		return ev, ok
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5s")
		return "", false
	}
}

func none(t *testing.T, ch <-chan string) {
	t.Helper()
	select {
	case ev := <-ch:
		t.Fatalf("unexpected event %q", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestEventsDecode(t *testing.T) {
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ch := w.C()

	inject := func(msg uint32, wParam uintptr) {
		t.Helper()
		if err := w.InjectForTest(msg, wParam, 0); err != nil {
			t.Fatal(err)
		}
	}

	inject(wmWTSSessionChange, wtsSessionLock)
	if ev, ok := recv(t, ch); !ok || ev != EventScreenLock {
		t.Fatalf("lock gave %q, %v; want %q", ev, ok, EventScreenLock)
	}
	inject(wmPowerBroadcast, pbtAPMSuspend)
	if ev, ok := recv(t, ch); !ok || ev != EventSleep {
		t.Fatalf("suspend gave %q, %v; want %q", ev, ok, EventSleep)
	}
	inject(wmWTSSessionChange, wtsSessionUnlock)
	inject(wmPowerBroadcast, 0x7) // PBT_APMRESUMESUSPEND
	none(t, ch)

	// A consumer that does not read never blocks the window thread: a
	// flood is coalesced and every injection returns.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			if err := w.InjectForTest(wmWTSSessionChange, wtsSessionLock, 0); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("injections blocked behind an unread channel")
	}
	n := 0
drain:
	for {
		select {
		case ev := <-ch:
			if ev != EventScreenLock {
				t.Fatalf("flood gave %q", ev)
			}
			n++
		case <-time.After(100 * time.Millisecond):
			break drain
		}
	}
	if n < 1 || n > eventQueue {
		t.Fatalf("flood delivered %d events, want 1..%d", n, eventQueue)
	}

	// Close ends the thread and closes the channel; it is idempotent.
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Err() != nil {
		t.Fatalf("Err() after Close = %v, want nil", w.Err())
	}
	if _, ok := recv(t, ch); ok {
		t.Fatal("channel still open after Close")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := w.InjectForTest(wmWTSSessionChange, wtsSessionLock, 0); err == nil {
		t.Fatal("inject after Close succeeded")
	}
}

// Someone else destroying the window (any same-desktop process can post
// WM_CLOSE) ends the watcher visibly: the channel closes instead of the
// events silently stopping.
func TestEventsWindowClosedExternally(t *testing.T) {
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.InjectForTest(0x0010, 0, 0); err != nil { // WM_CLOSE
		t.Fatal(err)
	}
	if _, ok := recv(t, w.C()); ok {
		t.Fatal("channel still open after the window was closed")
	}
	if w.Err() == nil {
		t.Fatal("Err() = nil after the window was closed by someone else")
	}
}

// Two watchers are independent (each window routes to its own channel).
func TestEventsTwoWatchers(t *testing.T) {
	a, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.InjectForTest(wmPowerBroadcast, pbtAPMSuspend, 0); err != nil {
		t.Fatal(err)
	}
	if ev, _ := recv(t, b.C()); ev != EventSleep {
		t.Fatalf("b got %q", ev)
	}
	none(t, a.C())
}

func TestLockEvents(t *testing.T) {
	ch, err := LockEvents()
	if err != nil {
		t.Fatal(err)
	}
	if ch == nil {
		t.Fatal("nil channel")
	}
	// The process-lifetime watcher is left running (as in the agent).
}
