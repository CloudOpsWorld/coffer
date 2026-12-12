//go:build windows

package winhw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/hw/storectr"
	"coffer/internal/store"
)

// The Windows machine counter (ruling R18).
//
// TBS blocks NV_DefineSpace for standard users (TPM_E_COMMAND_BLOCKED
// 0x80280400), so the Windows counter is not a TPM NV index but a file,
// counter2.dpapi in the data directory, whose content is a DPAPI blob
// (CryptProtectData, user scope, CRYPTPROTECT_UI_FORBIDDEN, entropy
// "coffer counter v1") of a package storectr counter store: its value and
// a random store id, which vault headers name ("dpapi:<16 hex>"), so that
// a recovery-key restore can replace a store that can no longer be read
// (final-review C1) and every file naming the old store is refused.
//
// DPAPI authenticates the blob, so a modified, truncated or foreign file
// fails CryptUnprotectData and is refused; a blob that decrypts but does
// not hold a storectr store is refused too. Only a missing file reads as
// 0. Nothing here prevents a process running as the user from deleting
// the file or putting back an older copy (DPAPI is keyed to the user, not
// to a monotonic hardware state), so the counter reports StrengthSoftware:
// it is the accepted R18 trade-off, the same rollback bound as the soft
// counter (an older blob can be replayed). Such a process can also call
// CryptProtectData itself and forge any value; DPAPI only keeps out other
// users without this user's DPAPI master key (as does the profile's
// inherited ACL on the data directory).
const (
	counterFileName = "counter2.dpapi"
	counterEntropy  = "coffer counter v1"
	counterDescr    = "coffer counter"
	// A DPAPI blob of a 22- or 31-byte plaintext is a few hundred bytes;
	// anything far larger is not ours and is refused before it is
	// decrypted.
	maxCounterFile = 64 << 10
)

// counter is the DPAPI counter family (storectr) plus the Plan 1 reader.
type counter struct {
	*storectr.Counter
	legacy hw.LegacyCounter
}

// NewCounter returns the DPAPI machine counter (hw.Counter v2) kept in
// dir\counter2.dpapi, reported as StrengthSoftware (ruling R18): a
// storectr counter family (hw.BindableCounter, hw.ProvisionedCounter,
// hw.ReplaceableCounter) of kind "dpapi".
//
// It also implements hw.LegacyCounter: Plan 1 on Windows kept the soft
// per-vault counter.json in the same directory, so a Plan 1 vault can
// migrate. ReadLegacy delegates to the soft counter's reader (read only).
// The soft machine counter counter2.json is never imported: switching
// counter implementations is the authenticated rebase of Task 11.
//
// Precondition (as for the soft counter): Increment is a read-modify-write
// of the file and is only safe while the caller holds store.Lock on the
// vault path (the vault does on every save).
func NewCounter(dir string) (hw.Counter, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("winhw: counter directory %q is not an absolute path", dir)
	}
	lc, ok := soft.NewCounter(dir).(hw.LegacyCounter)
	if !ok {
		return nil, errors.New("winhw: soft counter lost hw.LegacyCounter")
	}
	st := dpapiStore{path: filepath.Join(dir, counterFileName)}
	return &counter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), legacy: lc}, nil
}

func (c *counter) ReadLegacy(vaultID []byte) (uint64, error) { return c.legacy.ReadLegacy(vaultID) }

// dpapiStore is the storectr.Store of counter2.dpapi.
type dpapiStore struct{ path string }

// Get reads and unprotects the file: not found if it does not exist,
// CounterUnreadableError for anything that is not a DPAPI blob of ours.
func (d dpapiStore) Get() ([]byte, bool, error) {
	f, err := os.Open(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("winhw: reading the counter: %w", err)
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, maxCounterFile+1))
	if err != nil {
		return nil, false, fmt.Errorf("winhw: reading the counter: %w", err)
	}
	if len(blob) == 0 || len(blob) > maxCounterFile {
		return nil, false, &CounterUnreadableError{Path: d.path, Why: fmt.Sprintf("not a coffer counter (%d bytes)", len(blob))}
	}
	p, err := dpapiUnprotect(blob, []byte(counterEntropy))
	if err != nil {
		return nil, false, &CounterUnreadableError{Path: d.path, Why: "modified, not this user's, or its DPAPI key is lost: " + err.Error()}
	}
	return p, true, nil
}

// Put writes the store. Creating it (exists false: Get found none) never
// replaces a file: the counter is one per machine, but store.Lock only
// serialises users of one vault path, so two coffer processes on different
// vaults could both create a store, and the last rename would silently
// replace the first one's store id (audit E-10). The second creator fails
// instead, and a retry reads the store the first one made.
func (d dpapiStore) Put(data []byte, exists bool) error {
	blob, err := dpapiProtect(data, []byte(counterEntropy))
	if err != nil {
		return fmt.Errorf("winhw: protecting the counter: %w", err)
	}
	if err := writeAtomic(d.path, blob, exists); err != nil {
		if !exists && errors.Is(err, os.ErrExist) {
			return fmt.Errorf("winhw: creating the counter: another coffer process created %s at the same time; try again: %w", d.path, err)
		}
		return fmt.Errorf("winhw: writing the counter: %w", err)
	}
	return nil
}

// MoveAside renames counter2.dpapi to counter2.dpapi.unreadable-<UTC time>
// next to it (kept as evidence, never deleted).
func (d dpapiStore) MoveAside() (string, error) {
	if _, err := os.Lstat(d.path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	aside := fmt.Sprintf("%s.unreadable-%s", d.path, time.Now().UTC().Format("20060102T150405.000000000Z"))
	if err := store.Rename(d.path, aside); err != nil {
		return "", fmt.Errorf("winhw: moving the unreadable counter aside: %w", err)
	}
	return aside, nil
}

// CounterUnreadableError: counter2.dpapi exists but is not a readable
// coffer counter: modified or replaced, or this user's DPAPI master key is
// lost (an administrator reset the password, the profile was moved). It
// matches hw.ErrHardwareGone: the vault it guards can no longer be checked
// on this machine, and the way back is a restore with the recovery key.
type CounterUnreadableError struct{ Path, Why string }

func (e *CounterUnreadableError) Error() string {
	return fmt.Sprintf("winhw: the rollback counter %s cannot be read (%s); refusing it. If its DPAPI key was lost, "+
		"restore the vault from a backup with `coffer restore --force <backup>` and the recovery key", e.Path, e.Why)
}

func (e *CounterUnreadableError) Is(target error) bool { return target == hw.ErrHardwareGone }

func blobOf(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// takeBlob copies a DPAPI output blob and LocalFrees it.
func takeBlob(out *windows.DataBlob) []byte {
	if out.Data == nil {
		return nil
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size))
}

// dpapiProtect is CryptProtectData (current user, no UI) with entropy.
func dpapiProtect(plain, entropy []byte) ([]byte, error) {
	descr, _ := windows.UTF16PtrFromString(counterDescr)
	var ent *windows.DataBlob
	if len(entropy) > 0 {
		ent = blobOf(entropy)
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(blobOf(plain), descr, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	return takeBlob(&out), nil
}

// dpapiUnprotect is CryptUnprotectData (no UI) with entropy. A blob
// protected with other entropy, by another user, or modified fails.
func dpapiUnprotect(blob, entropy []byte) ([]byte, error) {
	var ent *windows.DataBlob
	if len(entropy) > 0 {
		ent = blobOf(entropy)
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blobOf(blob), nil, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("CryptUnprotectData: %w", err)
	}
	return takeBlob(&out), nil
}

// writeAtomic writes path durably: temp file in the same directory, fsync,
// close, then store.Rename (retried on Windows sharing violations) when
// replace is set, else a MoveFileEx without MOVEFILE_REPLACE_EXISTING,
// which fails (os.ErrExist) if path exists. It mirrors the soft counter's
// writer.
func writeAtomic(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".counter-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		err = store.Rename(tmp, path)
	} else {
		err = moveNoReplace(tmp, path)
	}
	if err != nil {
		return err
	}
	ok = true
	return nil
}

// moveNoReplace renames from to to, failing if to exists.
func moveNoReplace(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(f, t, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
