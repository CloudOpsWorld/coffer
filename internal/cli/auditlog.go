package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"coffer/internal/audit"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/vault"
)

// Audit-log genesis for the in-process ops that give a vault a new log on
// this machine (init, restore onto a machine without the vault's log): the
// log starts with a keyed entry describing where the vault came from, and is
// anchored in the vault. Unlike a quarantine after a verification failure,
// this is a normal start, so `audit verify` shows no warning.

// asideLog is an audit log that was moved out of the way.
type asideLog struct {
	name   string // file name (in the same directory)
	sha256 string // hex SHA-256 of its content
}

// moveAsideLog moves a log that does not belong to the vault being set up
// (another vault's, or one that does not verify against it) to
// <path>.<label>-<UTC timestamp>, keeping it for inspection. An empty file
// is simply removed. Returns nil if there was nothing to move.
func moveAsideLog(path, label string) (*asideLog, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("the audit log %s is not a regular file", path)
	}
	if fi.Size() == 0 {
		return nil, os.Remove(path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	np := path + "." + label + "-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	if _, err := os.Lstat(np); err == nil {
		return nil, fmt.Errorf("%s exists", np)
	}
	if err := store.Rename(path, np); err != nil {
		return nil, err
	}
	return &asideLog{name: filepath.Base(np), sha256: hex.EncodeToString(sum[:])}, nil
}

// describe is the Key of the entry that starts the new log: per-item
// history reads the name and SHA-256 back to anchor the moved-aside file.
func (a *asideLog) describe() string { return audit.MovedAsideText(a.name, a.sha256) }

// startLog creates the audit log at path (which must not exist: see
// moveAsideLog) for v, writes first as its keyed first entry, anchors it
// (SetLogHead) and saves v.
func startLog(v *vault.Vault, path string, first audit.Event) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("audit log %s exists", path)
	}
	l, err := audit.Open(path, v.ID())
	if err != nil {
		return err
	}
	defer l.Close()
	key := v.LogKey()
	defer secmem.Wipe(key)
	seq, mac, err := l.Append(key, first)
	if err != nil {
		return err
	}
	if err := v.SetLogHead(seq, mac); err != nil {
		return err
	}
	return v.Save()
}

// logHeadText describes a log head for an audit entry.
func logHeadText(seq uint64, mac []byte) string {
	if seq == 0 {
		return "log head: none"
	}
	return fmt.Sprintf("log head seq=%d mac=%s", seq, hex.EncodeToString(mac))
}
