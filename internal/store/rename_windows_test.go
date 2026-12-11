//go:build windows

package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// WriteAtomic succeeds while the target is held open for a moment without
// FILE_SHARE_DELETE (as an antivirus scan or indexer does), and the error
// classification covers exactly the two sharing errors.
func TestWriteAtomicRetriesWhileTargetHeld(t *testing.T) {
	if !transientRenameErr(&os.LinkError{Op: "rename", Err: windows.ERROR_SHARING_VIOLATION}) ||
		!transientRenameErr(&os.LinkError{Op: "rename", Err: windows.ERROR_ACCESS_DENIED}) ||
		transientRenameErr(&os.LinkError{Op: "rename", Err: windows.ERROR_FILE_NOT_FOUND}) {
		t.Fatal("transientRenameErr misclassifies")
	}
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(300 * time.Millisecond)
		windows.CloseHandle(h)
		close(released)
	}()
	start := time.Now()
	if err := WriteAtomic(p, []byte("new")); err != nil {
		t.Fatalf("WriteAtomic while the target was held: %v", err)
	}
	if time.Since(start) < 200*time.Millisecond {
		t.Fatal("WriteAtomic did not wait for the handle: the hold did not block the rename, so nothing was tested")
	}
	<-released
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
}
