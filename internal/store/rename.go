package store

import "time"

// renameBudget bounds how long Rename keeps retrying a transient failure.
const renameBudget = 2 * time.Second

// Rename is os.Rename, retried with backoff for up to about two seconds
// while it fails transiently. On Windows a file that was just written is
// often opened briefly by an antivirus scanner, the search indexer or a
// sync client, and MoveFileEx then fails with ERROR_ACCESS_DENIED or
// ERROR_SHARING_VIOLATION; those two errors are retried. Elsewhere it is
// os.Rename (nothing is retried).
//
// On Windows the rename is MoveFileEx with MOVEFILE_REPLACE_EXISTING and
// MOVEFILE_WRITE_THROUGH, so it is on disk when Rename returns (the
// Windows counterpart of the directory fsync WriteAtomic does on Unix): a
// vault file or rollback counter that a power loss could otherwise put
// back to its previous content after the other was already written.
func Rename(oldpath, newpath string) error {
	return renameRetry(osRename, time.Sleep, transientRenameErr, oldpath, newpath)
}

func renameRetry(rename func(string, string) error, sleep func(time.Duration), transient func(error) bool,
	oldpath, newpath string) error {
	delay := 5 * time.Millisecond
	var waited time.Duration
	for {
		err := rename(oldpath, newpath)
		if err == nil || !transient(err) || waited >= renameBudget {
			return err
		}
		d := min(delay, renameBudget-waited)
		sleep(d)
		waited += d
		delay = min(2*delay, 250*time.Millisecond)
	}
}
