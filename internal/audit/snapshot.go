package audit

import (
	"errors"
	"io"
	"os"
	"time"
)

// Snapshot is the current log as of one moment: a handle opened on it
// (openSide) and its size then. Its readers read only that prefix, so a
// caller can take the snapshot under its own lock (no write is half done,
// the file cannot be swapped) and read it after releasing the lock;
// entries appended meanwhile are not read. The handle keeps the file it
// opened even if the log is renamed aside meanwhile (on Windows too: see
// openNoFollow). A missing log is a Snapshot with no file.
type Snapshot struct {
	path string
	f    *os.File // nil: no log file
	size int64
}

// OpenSnapshot opens a snapshot of the log at path.
func OpenSnapshot(path string) (*Snapshot, error) {
	f, err := openSide(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Snapshot{path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Snapshot{path: path, f: f, size: fi.Size()}, nil
}

// Close closes the snapshot's handle.
func (s *Snapshot) Close() error {
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

// reader is the snapshot's prefix, read through stop.
func (s *Snapshot) reader(stop func() error) io.Reader {
	return stopReader(io.NewSectionReader(s.f, 0, s.size), stop)
}

// VerifyReport is VerifyReport over the snapshot. stop (optional) is
// checked before every read; its first non-nil error ends the read and is
// returned as is (never as ErrTampered).
func (s *Snapshot) VerifyReport(vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, stop func() error) (Report, error) {
	return s.VerifyReportWith(vaultID, KeyList(keys), headSeq, headMAC, stop)
}

// VerifyReportWith is VerifyReport with keys used only through Keys: once
// they are wiped the read ends with their error (see SealWith).
func (s *Snapshot) VerifyReportWith(vaultID []byte, keys Keys, headSeq uint64, headMAC []byte, stop func() error) (Report, error) {
	if s.f == nil {
		return Report{}, missingLog(headSeq)
	}
	res, err := verifyEntries(s.reader(stop), vaultID, keys, headSeq, headMAC, verifyOpts{})
	if err != nil {
		return Report{}, err
	}
	return res.Report, nil
}

// ItemHistory is ItemHistory over the snapshot. The side logs are read
// from the snapshot's directory as they are at read time, not as of the
// snapshot; that is harmless as long as the log is only moved aside at
// unlock (quarantine), which in the agent follows a vault close that stops
// the read. stop as for VerifyReport; it also ends the reads of side logs.
func (s *Snapshot) ItemHistory(vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string,
	since time.Time, limit int, stop func() error) (History, error) {
	return itemHistory(s, vaultID, KeyList(keys), headSeq, headMAC, itemID, since, limit, stop)
}

// ItemHistoryWith is ItemHistory with keys used only through Keys: once
// they are wiped the read ends with their error (see SealWith).
func (s *Snapshot) ItemHistoryWith(vaultID []byte, keys Keys, headSeq uint64, headMAC []byte, itemID string,
	since time.Time, limit int, stop func() error) (History, error) {
	return itemHistory(s, vaultID, keys, headSeq, headMAC, itemID, since, limit, stop)
}

// missingLog is the verdict on a log file that does not exist: an empty
// log if no head was ever stored, else tampering.
func missingLog(headSeq uint64) error {
	if headSeq == 0 {
		return nil
	}
	return tampered(headSeq, "log file missing")
}

// stopped wraps an error of a stop function, so readers pass it through
// as is instead of as tampering (scanEntries).
type stopped struct{ err error }

func (e *stopped) Error() string { return e.err.Error() }
func (e *stopped) Unwrap() error { return e.err }

// stopErr returns stop's error, if any, as a *stopped.
func stopErr(stop func() error) error {
	if stop == nil {
		return nil
	}
	if err := stop(); err != nil {
		return &stopped{err}
	}
	return nil
}

// unstopped returns the stop function's own error if err is a *stopped,
// else nil.
func unstopped(err error) error {
	var s *stopped
	if errors.As(err, &s) {
		return s.err
	}
	return nil
}

type stopRd struct {
	r    io.Reader
	stop func() error
}

func (r stopRd) Read(p []byte) (int, error) {
	if err := stopErr(r.stop); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// stopReader returns r, checking stop before every read (nil: r itself).
func stopReader(r io.Reader, stop func() error) io.Reader {
	if stop == nil {
		return r
	}
	return stopRd{r, stop}
}

type capRd struct {
	r    io.Reader
	left int64
}

func (r *capRd) Read(p []byte) (int, error) {
	if int64(len(p)) > r.left+1 {
		p = p[:r.left+1]
	}
	n, err := r.r.Read(p)
	r.left -= int64(n)
	if r.left < 0 {
		return n, &stopped{ErrFreshLogTooLarge}
	}
	return n, err
}

// capReader returns r, failing with ErrFreshLogTooLarge (passed through as
// a *stopped) once more than max bytes are read (max <= 0: r itself).
func capReader(r io.Reader, max int64) io.Reader {
	if max <= 0 {
		return r
	}
	return &capRd{r: r, left: max}
}
