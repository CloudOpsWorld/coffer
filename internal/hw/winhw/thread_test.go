//go:build windows

package winhw

import (
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// Audit E-05: the prompt owner window never hands the foreground right to
// every process on the desktop (AllowSetForegroundWindow(ASFW_ANY)).
func TestNoForegroundGrantToAnyProcess(t *testing.T) {
	for _, f := range []string{"window.go", "events.go", "hello.go", "presence.go", "ncrypt.go"} {
		src := readSource(t, f)
		if strings.Contains(src, `"AllowSetForegroundWindow"`) || regexp.MustCompile(`0x[Ff]{8}\b`).MatchString(src) {
			t.Errorf("%s calls AllowSetForegroundWindow or uses ASFW_ANY", f)
		}
	}
}

// Audit E-09: the threads that owned a window (and so a message queue)
// are never handed back to the Go scheduler: they end with their goroutine.
func TestWindowThreadsNeverUnlocked(t *testing.T) {
	for _, f := range []string{"window.go", "events.go"} {
		if strings.Contains(readSource(t, f), "UnlockOSThread") {
			t.Errorf("%s unlocks a window thread", f)
		}
	}
}

// countPosts replaces postQuit for the test and counts the WM_QUIT posts.
func countPosts(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	old := postQuit
	postQuit = func(tid uint32) bool {
		n.Add(1)
		return old(tid)
	}
	t.Cleanup(func() { postQuit = old })
	return &n
}

// Audit E-07: once the watcher thread has ended (its window was closed by
// someone else), Close posts nothing: Windows may have given the thread ID
// to another thread, of any process.
func TestEventsCloseAfterThreadEndedPostsNothing(t *testing.T) {
	posts := countPosts(t)
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.InjectForTest(0x0010, 0, 0); err != nil { // WM_CLOSE
		t.Fatal(err)
	}
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher thread did not end after WM_CLOSE")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n := posts.Load(); n != 0 {
		t.Fatalf("Close posted WM_QUIT %d times to an ended thread", n)
	}
	// A running watcher is still stopped by Close.
	w2, err := WatchLockEvents()
	if err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	if posts.Load() == 0 {
		t.Fatal("Close of a running watcher posted no WM_QUIT")
	}
	select {
	case <-w2.done:
	default:
		t.Fatal("Close returned before the watcher thread ended")
	}
}

// The prompt owner window's thread ends on release, and release posts
// nothing once it has.
func TestOwnerWindowRelease(t *testing.T) {
	posts := countPosts(t)
	hwnd, release, err := ownerWindowForPrompt()
	if err != nil {
		t.Fatal(err)
	}
	if hwnd == 0 {
		t.Fatal("no window")
	}
	release()
	if posts.Load() != 1 {
		t.Fatalf("release posted %d WM_QUITs, want 1", posts.Load())
	}
	if r, _, _ := procIsWindow.Call(hwnd); r != 0 {
		t.Fatal("the owner window still exists after release")
	}
	release() // idempotent: the thread is gone, nothing is posted
	if posts.Load() != 1 {
		t.Fatalf("a second release posted again (%d)", posts.Load())
	}
}
