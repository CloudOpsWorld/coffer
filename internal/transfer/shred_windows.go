//go:build windows

package transfer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// shredFile zero-fills the regular file at p in place (best effort against
// later recovery of the deleted blocks) and removes it, all through one
// handle opened without following reparse points
// (FILE_FLAG_OPEN_REPARSE_POINT): the attributes come from that handle
// (GetFileInformationByHandle), a symlink or junction put at p is only
// deleted itself, never written through, and the delete (delete-on-close
// disposition) applies to the same object that was checked (audit finding
// A-12). A file with more than one link (a hard link) is not written
// either, only this name removed (V-AB-03). A missing p gives an error
// matching fs.ErrNotExist.
func shredFile(p string) error {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(pp, windows.GENERIC_WRITE|windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("transfer: inspect %s: %w", filepath.Base(p), err)
	}
	var werr error
	// A reparse point or directory is only deleted itself; so is a file
	// with other names (a hard link planted at p, V-AB-03): deleting the
	// entry removes only this name, and nothing is written through it.
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) == 0 &&
		info.NumberOfLinks == 1 {
		werr = zeroFill(h, uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow))
		if werr != nil {
			werr = fmt.Errorf("transfer: overwrite %s: %w", filepath.Base(p), werr)
		}
	}
	disp := struct{ DeleteFile bool }{true} // FILE_DISPOSITION_INFO
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo,
		(*byte)(unsafe.Pointer(&disp)), uint32(unsafe.Sizeof(disp))); err != nil {
		return errors.Join(werr, fmt.Errorf("transfer: remove %s: %w", filepath.Base(p), err))
	}
	return werr
}

func zeroFill(h windows.Handle, size uint64) error {
	buf := make([]byte, 64<<10)
	for size > 0 {
		n := uint64(len(buf))
		if size < n {
			n = size
		}
		var done uint32
		if err := windows.WriteFile(h, buf[:n], &done, nil); err != nil {
			return err
		}
		if done == 0 {
			return errors.New("short write")
		}
		size -= uint64(done)
	}
	return windows.FlushFileBuffers(h)
}
