//go:build windows

package winhost

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/clipboard"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

var errClosed = errors.New("coffer-desktop is closing")

// Shell file dialogs (shobjidl.h).
var (
	clsidFileSaveDialog = windows.GUID{Data1: 0xC0B4E2F3, Data2: 0xBA21, Data3: 0x4773, Data4: [8]byte{0x8D, 0xBA, 0x33, 0x5E, 0xC9, 0x46, 0xEB, 0x8B}}
	clsidFileOpenDialog = windows.GUID{Data1: 0xDC1C5A9C, Data2: 0xE88A, Data3: 0x4DDE, Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	iidFileSaveDialog   = windows.GUID{Data1: 0x84BCCD23, Data2: 0x5FDE, Data3: 0x4CDB, Data4: [8]byte{0xAE, 0xA4, 0xAF, 0x64, 0xB8, 0x3D, 0x78, 0xAB}}
	iidFileOpenDialog   = windows.GUID{Data1: 0xD57C7288, Data2: 0xD4AD, Data3: 0x4768, Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60}}
)

// IFileDialog vtable slots (IModalWindow::Show is 3).
const (
	fdShow                = 3
	fdSetFileTypes        = 4
	fdSetOptions          = 9
	fdGetOptions          = 10
	fdSetFileName         = 15
	fdGetFileName         = 16
	fdSetTitle            = 17
	fdGetResult           = 20
	fdSetDefaultExtension = 22
	siGetDisplayName      = 5

	fosOverwritePrompt = 0x2
	fosNoChangeDir     = 0x8
	fosForceFileSystem = 0x40
	fosPathMustExist   = 0x800
	fosFileMustExist   = 0x1000
	sigdnFileSysPath   = 0x80058000
	hrCancelled        = 0x800704C7
	clsctxInprocServer = 0x1
)

type dialogSpec struct {
	save                   bool
	title, suggested, ext  string
	filterName, filterSpec string
}

// newDialog creates and configures a file dialog (UI thread, COM STA).
func newDialog(d dialogSpec) (unsafe.Pointer, error) {
	clsid, iid := &clsidFileOpenDialog, &iidFileOpenDialog
	if d.save {
		clsid, iid = &clsidFileSaveDialog, &iidFileSaveDialog
	}
	var dlg unsafe.Pointer
	if r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(clsid)), 0, clsctxInprocServer, uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(&dlg))); int32(r) < 0 {
		return nil, fmt.Errorf("coffer-desktop: file dialog: HRESULT 0x%08x", uint32(r))
	}
	var opts uint32
	comCall(dlg, fdGetOptions, uintptr(unsafe.Pointer(&opts)))
	opts |= fosForceFileSystem | fosNoChangeDir | fosPathMustExist
	if d.save {
		opts |= fosOverwritePrompt
	} else {
		opts |= fosFileMustExist
	}
	comCall(dlg, fdSetOptions, uintptr(opts))
	if d.title != "" {
		comCall(dlg, fdSetTitle, uintptr(unsafe.Pointer(utf16(d.title))))
	}
	if d.filterSpec != "" {
		spec := [1]struct{ name, spec *uint16 }{{utf16(d.filterName), utf16(d.filterSpec)}}
		comCall(dlg, fdSetFileTypes, 1, uintptr(unsafe.Pointer(&spec[0])))
	}
	if d.ext != "" {
		comCall(dlg, fdSetDefaultExtension, uintptr(unsafe.Pointer(utf16(d.ext))))
	}
	if d.suggested != "" {
		comCall(dlg, fdSetFileName, uintptr(unsafe.Pointer(utf16(d.suggested))))
	}
	return dlg, nil
}

// showDialog runs a file dialog owned by owner; ok is false if cancelled.
func showDialog(owner windows.HWND, d dialogSpec) (path string, ok bool, err error) {
	dlg, err := newDialog(d)
	if err != nil {
		return "", false, err
	}
	defer comRelease(dlg)
	switch r := comCall(dlg, fdShow, uintptr(owner)); {
	case uint32(r) == hrCancelled:
		return "", false, nil
	case int32(r) < 0:
		return "", false, fmt.Errorf("coffer-desktop: file dialog: HRESULT 0x%08x", uint32(r))
	}
	var item unsafe.Pointer
	if r := comCall(dlg, fdGetResult, uintptr(unsafe.Pointer(&item))); int32(r) < 0 {
		return "", false, fmt.Errorf("coffer-desktop: file dialog result: HRESULT 0x%08x", uint32(r))
	}
	defer comRelease(item)
	var p *uint16
	if r := comCall(item, siGetDisplayName, sigdnFileSysPath, uintptr(unsafe.Pointer(&p))); int32(r) < 0 {
		return "", false, fmt.Errorf("coffer-desktop: file dialog path: HRESULT 0x%08x", uint32(r))
	}
	path = windows.UTF16PtrToString(p)
	procCoTaskMemFree.Call(uintptr(unsafe.Pointer(p)))
	return path, true, nil
}

// dialog runs showDialog on the UI thread for the worker.
func (a *App) dialog(d dialogSpec) (path string, ok bool, err error) {
	if !a.onUIWait(func() {
		a.showMain()
		path, ok, err = showDialog(a.main, d)
	}) {
		return "", false, errClosed
	}
	return path, ok, err
}

// backupName is the file name a backup is suggested under.
func backupName(t time.Time) string { return "coffer-backup-" + t.Format(time.DateOnly) + ".cbk" }

// ChooseBackupPath implements bridge.Host.
func (a *App) ChooseBackupPath() (string, bool, error) {
	return a.dialog(dialogSpec{save: true, title: "Save a backup of the vault", suggested: backupName(time.Now()), ext: "cbk",
		filterName: "coffer backup", filterSpec: "*.cbk"})
}

// SaveFile implements bridge.Host: the person picks where data is
// written. data is wiped.
func (a *App) SaveFile(suggested string, data []byte) (bool, error) {
	defer secmem.Wipe(data)
	path, ok, err := a.dialog(dialogSpec{save: true, title: "Save file", suggested: filepath.Base(suggested)})
	if err != nil || !ok {
		return false, err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return false, fmt.Errorf("coffer-desktop: save %s: %w", filepath.Base(path), err)
	}
	return true, nil
}

// fileStore keeps attached files' bytes host-side until put takes them.
type fileStore struct {
	mu    sync.Mutex
	files map[string][]byte
}

// OpenFile implements bridge.Host: the person picks a file (at most
// vault.MaxFileValue bytes); its bytes stay here under a one-use token.
func (a *App) OpenFile() (token, name string, size int, ok bool, err error) {
	path, ok, err := a.dialog(dialogSpec{title: "Attach a file"})
	if err != nil || !ok {
		return "", "", 0, false, err
	}
	data, err := readCapped(path, vault.MaxFileValue)
	if err != nil {
		return "", "", 0, false, err
	}
	var t [16]byte
	if _, err := rand.Read(t[:]); err != nil {
		secmem.Wipe(data)
		return "", "", 0, false, err
	}
	token = hex.EncodeToString(t[:])
	a.files.mu.Lock()
	if a.files.files == nil {
		a.files.files = map[string][]byte{}
	}
	a.files.files[token] = data
	a.files.mu.Unlock()
	return token, filepath.Base(path), len(data), true, nil
}

func readCapped(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("coffer-desktop: open %s: %w", filepath.Base(path), err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("coffer-desktop: read %s: %w", filepath.Base(path), err)
	}
	if st.Size() > int64(max) {
		return nil, fmt.Errorf("coffer-desktop: %s is larger than %d bytes", filepath.Base(path), max)
	}
	// One buffer of the file's size (and a byte to see it grow): no grown,
	// unwipeable copies of its contents are left behind.
	size := int(st.Size())
	buf := make([]byte, size+1)
	n, err := io.ReadFull(f, buf) // the file's end gives (UnexpectedEOF or EOF, size)
	switch {
	case err != nil && err != io.ErrUnexpectedEOF && err != io.EOF:
		secmem.Wipe(buf)
		return nil, fmt.Errorf("coffer-desktop: read %s: %w", filepath.Base(path), err)
	case err == nil || n != size:
		secmem.Wipe(buf)
		return nil, fmt.Errorf("coffer-desktop: %s changed while it was read", filepath.Base(path))
	}
	return buf[:n:n], nil
}

// wipeAll wipes and forgets every attached file not yet saved (a lock or
// quit: none may outlive the page that attached it).
func (s *fileStore) wipeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, b := range s.files {
		secmem.Wipe(b)
		delete(s.files, k)
	}
}

// TakeFile implements bridge.Host: the bytes behind token, once.
func (a *App) TakeFile(token string) ([]byte, bool) {
	a.files.mu.Lock()
	defer a.files.mu.Unlock()
	b, ok := a.files.files[token]
	delete(a.files.files, token)
	return b, ok
}

// clearsAfter is how long a copied value stays on the clipboard.
const clearsAfter = 30 * time.Second

// Copy implements bridge.Host: the value goes on the clipboard (out of
// clipboard history and cloud clipboard) and is cleared after 30 s if it
// is still there, or sooner: on lock and when the app quits. secret is
// wiped.
func (a *App) Copy(secret []byte) error {
	a.mu.Lock()
	clip := a.clip
	a.mu.Unlock()
	stop, err := clipboard.CopyFor(clip, secret, clearsAfter)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.clipStop = stop
	a.mu.Unlock()
	return nil
}

// clearClipboard clears the clipboard now if it still holds the last value
// copied (CopyFor's stop); anything copied since by someone else stays.
func (a *App) clearClipboard() {
	a.mu.Lock()
	stop := a.clipStop
	a.clipStop = nil
	a.mu.Unlock()
	if stop != nil {
		stop()
	}
}
