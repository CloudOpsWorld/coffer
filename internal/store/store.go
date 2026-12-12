// Package store provides crash-safe file writes, single-writer locking and
// platform paths for the coffer vault.
package store

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrBusy is returned by Lock when another holder has the lock.
var ErrBusy = errors.New("store: locked by another process")

// beforeRename is a test hook invoked after the temp file is durable and
// before it is renamed over the target.
var beforeRename func()

// WriteAtomic replaces path with data so that a crash leaves either the old
// or the new content, never a mix: the data goes to a temp file (os.CreateTemp: mode 0600) in the
// same directory, is fsynced, then renamed over path (on Windows os.Rename
// uses MoveFileEx with REPLACE_EXISTING); on Unix the directory is fsynced
// afterwards. A transient Windows sharing failure of the rename is retried
// briefly (Rename). The temp file is removed on any failure.
func WriteAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if beforeRename != nil {
		beforeRename()
	}
	if err = Rename(tmp, path); err != nil {
		return err
	}
	return SyncDir(dir)
}
