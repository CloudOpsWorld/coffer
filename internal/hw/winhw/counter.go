//go:build windows

package winhw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/store"
)

// The Windows machine counter (ruling R18).
//
// TBS blocks NV_DefineSpace for standard users (TPM_E_COMMAND_BLOCKED
// 0x80280400), so the Windows counter is not a TPM NV index but a file,
// counter2.dpapi in the data directory, whose content is a DPAPI blob
// (CryptProtectData, user scope, CRYPTPROTECT_UI_FORBIDDEN, entropy
// "coffer counter v1") of the plaintext counterMagic ‖ uint64 big-endian.
//
// DPAPI authenticates the blob, so a modified, truncated or foreign file
// fails CryptUnprotectData and is refused; a blob that decrypts but does
// not hold exactly magic+8 bytes is refused too. Only a missing file reads
// as 0. Nothing here prevents a process running as the user from deleting
// the file or putting back an older copy (DPAPI is keyed to the user, not
// to a monotonic hardware state), so the counter reports StrengthSoftware:
// it is the accepted R18 trade-off, the same rollback bound as the soft
// counter (an older blob can be replayed). DPAPI only stops forging a new
// value without the user's DPAPI master key; other users are kept out by
// the profile's inherited ACL on the data directory, not by DPAPI.
const (
	counterFileName = "counter2.dpapi"
	counterMagic    = "coffer-ctr-v1\x00"
	counterEntropy  = "coffer counter v1"
	counterDescr    = "coffer counter"
	// A DPAPI blob of 22 bytes is a few hundred bytes; anything far
	// larger is not ours and is refused before it is decrypted.
	maxCounterFile = 64 << 10
)

type counter struct {
	mu     sync.Mutex
	path   string
	legacy hw.LegacyCounter
}

// NewCounter returns the DPAPI machine counter (hw.Counter v2) kept in
// dir\counter2.dpapi, reported as StrengthSoftware (ruling R18).
//
// It also implements hw.LegacyCounter: Plan 1 on Windows kept the soft
// per-vault counter.json in the same directory, so a Plan 1 vault can
// migrate. ReadLegacy delegates to the soft counter's reader (read only).
// The soft machine counter counter2.json is never imported: switching
// counter implementations is the authenticated rebase of Task 11.
//
// Precondition (as for the soft counter): Increment is a read-modify-write
// of the file and is only safe while the caller holds store.Lock on the
// vault path (the vault does on every save); the mutex covers only callers
// sharing this instance.
func NewCounter(dir string) (hw.Counter, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("winhw: counter directory %q is not an absolute path", dir)
	}
	lc, ok := soft.NewCounter(dir).(hw.LegacyCounter)
	if !ok {
		return nil, errors.New("winhw: soft counter lost hw.LegacyCounter")
	}
	return &counter{path: filepath.Join(dir, counterFileName), legacy: lc}, nil
}

func (c *counter) Strength() hw.Strength { return hw.StrengthSoftware }

func (c *counter) ReadLegacy(vaultID []byte) (uint64, error) { return c.legacy.ReadLegacy(vaultID) }

func (c *counter) Read() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load()
}

func (c *counter) Increment() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.load()
	if err != nil {
		return 0, err
	}
	if v == ^uint64(0) {
		return 0, errors.New("winhw: counter exhausted")
	}
	blob, err := dpapiProtect(binary.BigEndian.AppendUint64([]byte(counterMagic), v+1), []byte(counterEntropy))
	if err != nil {
		return 0, fmt.Errorf("winhw: protecting the counter: %w", err)
	}
	if err := writeAtomic(c.path, blob); err != nil {
		return 0, fmt.Errorf("winhw: writing the counter: %w", err)
	}
	return v + 1, nil
}

// load reads the counter: 0 if the file does not exist, an error for
// anything that is not a valid blob of ours.
func (c *counter) load() (uint64, error) {
	f, err := os.Open(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("winhw: reading the counter: %w", err)
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, maxCounterFile+1))
	if err != nil {
		return 0, fmt.Errorf("winhw: reading the counter: %w", err)
	}
	if len(blob) == 0 || len(blob) > maxCounterFile {
		return 0, &CounterUnreadableError{Path: c.path, Why: fmt.Sprintf("not a coffer counter (%d bytes)", len(blob))}
	}
	p, err := dpapiUnprotect(blob, []byte(counterEntropy))
	if err != nil {
		return 0, &CounterUnreadableError{Path: c.path, Why: "modified, not this user's, or its DPAPI key is lost: " + err.Error()}
	}
	if len(p) != len(counterMagic)+8 || !bytes.HasPrefix(p, []byte(counterMagic)) {
		return 0, &CounterUnreadableError{Path: c.path, Why: "unexpected content"}
	}
	return binary.BigEndian.Uint64(p[len(counterMagic):]), nil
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

// writeAtomic replaces path with data durably: temp file in the same
// directory, fsync, close, store.Rename (retried on Windows sharing
// violations). It mirrors the soft counter's writer.
func writeAtomic(path string, data []byte) error {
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
	if err := store.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
