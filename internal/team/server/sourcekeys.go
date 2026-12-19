package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	fsx "coffer/internal/store"
)

// Rule 5's sources in the chain (T12-8). A refused-connections alert's
// chain record is kept for good, so it names its source (an address, or
// an IPv6 /64) only as sourceTag: "hmac MONTH HEX", the first 16 bytes
// of HMAC-SHA256 under the key of the UTC month the alert was raised in.
// One address within one month has one tag, so the admins can tell the
// same source again within the month; each month's key is a file of
// sourceKeySize random bytes in the server directory's sourceKeyDir,
// readable by the server's user only, and is deleted sourceKeyLife after
// its month began (pruneSourceKeys, at load and at the ticks), after
// which, once every copy of the key is gone (a backup or snapshot of the
// server directory keeps one: review m-3), that month's tags name no
// address anyone can find again (crypto-shredding). A key file of the
// wrong size, or of zero bytes only (a crash before its write was
// synced), is made again. The plain source goes only into the alert mailed to
// the admins and the in-memory table of refusals (refTable).
const (
	sourceKeyDir  = "source-keys"
	sourceKeySize = 32
	sourceKeyLife = 90 * 24 * time.Hour
)

// sourceKeyMonth is the name of t's month's key file, "2006-01.key".
func sourceKeyMonth(t time.Time) string { return t.UTC().Format("2006-01") }

// sourceTag is source as a rule-5 alert's chain record names it, under
// the key of t's month; "" when that key cannot be had (logged): the
// record then names no source. Call with s.mu held.
func (s *Server) sourceTag(source string, t time.Time) string {
	if source == "" {
		return ""
	}
	m := sourceKeyMonth(t)
	k, err := s.sourceKey(m)
	if err != nil {
		s.logf("alert refused-connections: the source key of %s: %v; its chain record names no source", m, err)
		return ""
	}
	h := hmac.New(sha256.New, k)
	io.WriteString(h, source)
	return fmt.Sprintf("hmac %s %x", m, h.Sum(nil)[:16])
}

// sourceKey is month m's key, made when missing; the latest one used is
// kept in memory, until Close. Call with s.mu held.
func (s *Server) sourceKey(m string) ([]byte, error) {
	if s.srcClosed {
		return nil, errors.New("the server is closed")
	}
	if s.srcKeyMonth == m && s.srcKey != nil {
		return s.srcKey, nil
	}
	dir := filepath.Join(s.cfg.Dir, sourceKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, m+".key")
	k, err := readSourceKey(p)
	if errors.Is(err, errSourceKeySize) || errors.Is(err, errSourceKeyZero) {
		// Left short, or its size without its data, by a crash before
		// its write was synced (review m-1, final review M11): it never
		// held a key that tagged anything, so it is treated as absent
		// and made again.
		s.logf("source keys: %v; made again", err)
		if err := os.Remove(p); err != nil {
			return nil, err
		}
		k, err = nil, os.ErrNotExist
	}
	if errors.Is(err, os.ErrNotExist) {
		k = make([]byte, sourceKeySize)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		err = writeSourceKey(p, k)
	}
	if err != nil {
		clear(k) // made, but not kept
		return nil, err
	}
	clear(s.srcKey) // the last month's, no longer used (review m-4)
	s.srcKey, s.srcKeyMonth = k, m
	return k, nil
}

// errSourceKeySize: a key file is not sourceKeySize bytes long.
var errSourceKeySize = errors.New("a source key file of the wrong size")

// errSourceKeyZero: a key file holds only zero bytes, a key anyone could
// guess.
var errSourceKeyZero = errors.New("a source key file of zero bytes")

// sourceKeyFail, when set (tests), is called with each new key before it
// is written; an error stands in for a failed write.
var sourceKeyFail func(k []byte) error

// pruneSourceKeys deletes the source keys of months that began more than
// sourceKeyLife before now, and drops the one in memory if it is one.
// A name that is not a month's key is left alone (and logged). Call with
// s.mu held.
func (s *Server) pruneSourceKeys(now time.Time) {
	dir := filepath.Join(s.cfg.Dir, sourceKeyDir)
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.logf("source keys: %v", err)
		return
	}
	for _, d := range des {
		m, ok := strings.CutSuffix(d.Name(), ".key")
		start, err := time.Parse("2006-01", m)
		if !ok || err != nil {
			s.logf("source keys: %s is not a month's key; left alone", d.Name())
			continue
		}
		if now.Sub(start) <= sourceKeyLife {
			continue
		}
		if err := os.Remove(filepath.Join(dir, d.Name())); err != nil {
			s.logf("source keys: deleting %s: %v", d.Name(), err)
			continue
		}
		if s.srcKeyMonth == m {
			clear(s.srcKey)
			s.srcKey, s.srcKeyMonth = nil, ""
		}
	}
}

// readSourceKey reads a key file of sourceKeySize bytes that only the
// server's user can read.
func readSourceKey(p string) ([]byte, error) {
	f, err := fsx.OpenRegular(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := fsx.CheckPrivate(f); err != nil {
		return nil, err
	}
	k, err := io.ReadAll(io.LimitReader(f, sourceKeySize+1))
	if err != nil {
		clear(k)
		return nil, err
	}
	if len(k) != sourceKeySize {
		clear(k)
		return nil, fmt.Errorf("%w: %s: %d bytes, want %d", errSourceKeySize, p, len(k), sourceKeySize)
	}
	if [sourceKeySize]byte(k) == ([sourceKeySize]byte{}) {
		return nil, fmt.Errorf("%w: %s", errSourceKeyZero, p)
	}
	return k, nil
}

// writeSourceKey creates the new key file p, readable by the server's
// user only.
func writeSourceKey(p string, k []byte) error {
	if sourceKeyFail != nil {
		if err := sourceKeyFail(k); err != nil {
			return err
		}
	}
	f, err := fsx.CreatePrivate(p)
	if err != nil {
		return err
	}
	if _, err := f.Write(k); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(p)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(p)
		return err
	}
	return fsx.SyncDir(filepath.Dir(p))
}
