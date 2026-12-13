//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// Tests that never prompt and never touch the Secure Enclave or the
// Keychain (plain `go test` must not; global constraints). The prompting
// tests are in realhw_test.go (build tag realhw + COFFER_REAL_HW=1).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"coffer/internal/hw"
)

// TestMode prints the signing mode; scripts/mac-test.sh greps the line.
func TestMode(t *testing.T) {
	m := Mode()
	if m != ModeSigned && m != ModeEphemeralDev {
		t.Fatalf("Mode() = %q", m)
	}
	t.Logf("MACHW_MODE=%s", m)
}

// TestSEDeleteForeignRefused: Delete refuses handles that do not name a
// coffer vault key before any keychain call (a parse error, not
// ErrHardwareGone, which would mean the keychain was queried).
func TestSEDeleteForeignRefused(t *testing.T) {
	b := newSecureEnclave(VaultKeyPrefix)
	foreign := testHandle(t, "someone-elses-", kindPermanent).encode() // same shape, other prefix
	foreign2 := bytes.Replace(testHandle(t, VaultKeyPrefix, kindPermanent).encode(), []byte("coffer-vault-"), []byte("coffer-vaulx-"), 1)
	for name, raw := range map[string][]byte{"other prefix": foreign, "near-miss prefix": foreign2, "garbage": []byte("com.apple.some.key")} {
		err := b.Delete(raw)
		if err == nil || errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "bad device handle") {
			t.Errorf("%s: Delete = %v, want a bad-handle refusal", name, err)
		}
		if _, err := b.Secret(raw, hw.Prompt{Reason: "x"}); err == nil || !strings.Contains(err.Error(), "bad device handle") {
			t.Errorf("%s: Secret = %v, want a bad-handle refusal", name, err)
		}
	}
	// A test backend's prefix must still be a coffer prefix.
	defer func() {
		if recover() == nil {
			t.Error("newSecureEnclave accepted a non-coffer prefix")
		}
	}()
	newSecureEnclave("evil-")
}

var _ hw.RequestKeyDeleter = (*SecureEnclave)(nil)

// Audit E-14: two move-asides within one second get different accounts.
func TestAsideAccountNanoseconds(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 1, time.UTC)
	a, b := asideAccount("machine", now), asideAccount("machine", now.Add(time.Nanosecond))
	if a == b || a != "machine.unreadable-20261213T100000.000000001Z" {
		t.Fatalf("aside accounts %q, %q", a, b)
	}
}

// F-A handoff (A-02 hardening): DeleteRequestKey refuses a vault key's
// handle, and Delete a request key's, before any keychain call.
func TestSERequestKeyDeleteRefusesVaultKeys(t *testing.T) {
	b := newSecureEnclave(VaultKeyPrefix)
	vlt := testHandle(t, VaultKeyPrefix, kindPermanent).encode()
	req := requestHandle(t, RequestKeyPrefix, hw.PendingEnrollKeyID()).encode()
	if err := b.DeleteRequestKey(vlt); !errors.Is(err, hw.ErrNotRequestKey) {
		t.Fatalf("DeleteRequestKey(vault key) = %v, want ErrNotRequestKey", err)
	}
	if err := b.Delete(req); err == nil || errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "bad device handle") {
		t.Fatalf("Delete(request key) = %v, want a bad-handle refusal", err)
	}
	// An ephemeral request key this process does not hold: gone, no
	// keychain access.
	eph := requestHandle(t, RequestKeyPrefix, hw.PendingEnrollKeyID())
	eph.kind = kindEphemeral
	if err := b.DeleteRequestKey(eph.encode()); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("DeleteRequestKey(ephemeral request key) = %v, want ErrHardwareGone", err)
	}
}

// An ephemeral-kind handle of a key this process does not hold is gone,
// without any keychain access.
func TestSEEphemeralHandleGone(t *testing.T) {
	b := newSecureEnclave(VaultKeyPrefix)
	raw := testHandle(t, VaultKeyPrefix, kindEphemeral).encode()
	if _, err := b.Secret(raw, hw.Prompt{Reason: "x"}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Secret = %v, want ErrHardwareGone", err)
	}
	if err := b.Delete(raw); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Delete = %v, want ErrHardwareGone", err)
	}
}

func TestPromptTruncate(t *testing.T) {
	p := hw.Prompt{
		Reason:    "unlock",
		Item:      strings.Repeat("very-long-item-name-😀-", 100),
		Requester: "/usr/bin/ssh (zsh → Terminal)",
	}
	s := promptText(p)
	if n := len(utf16.Encode([]rune(s))); n > maxPromptUTF16 {
		t.Fatalf("prompt is %d UTF-16 units, limit %d", n, maxPromptUTF16)
	}
	if !strings.HasPrefix(s, "coffer: unlock very-long-item-name") || !strings.HasSuffix(s, "… for /usr/bin/ssh (zsh → Terminal)") {
		t.Fatalf("prompt %q lost its reason or requester", s)
	}
	if promptText(hw.Prompt{}) == "" {
		t.Fatal("empty prompt: evaluatePolicy would raise an exception")
	}
	if got := promptText(hw.Prompt{Reason: "a\u202eb", Item: "x\ny"}); strings.ContainsAny(got, "\u202e\n") {
		t.Fatalf("prompt %q kept control/format characters", got)
	}
}

// counterMagic is the item content's prefix before store ids (storectr
// format v1: magic, value), still read and migrated.
const counterMagic = "coffer-ctr-v1\x00"

func encodeCounter(v uint64) []byte { return binary.BigEndian.AppendUint64([]byte(counterMagic), v) }

type memStore struct {
	v      []byte
	found  bool
	putErr error
}

func (m *memStore) Get() ([]byte, bool, error) { return bytes.Clone(m.v), m.found, nil }
func (m *memStore) MoveAside() (string, error) {
	m.v, m.found = nil, false
	return "aside", nil
}
func (m *memStore) Put(v []byte, exists bool) error {
	if m.putErr != nil {
		return m.putErr
	}
	if exists != m.found {
		return errors.New("memStore: exists flag does not match the store")
	}
	m.v, m.found = bytes.Clone(v), true
	return nil
}

func TestCounter(t *testing.T) {
	m := &memStore{}
	c := newCounter(m)
	if c.Strength() != hw.StrengthSoftware {
		t.Fatal("the Keychain counter must report StrengthSoftware")
	}
	if v, err := c.Read(); err != nil || v != 0 {
		t.Fatalf("Read on empty = %d, %v", v, err)
	}
	for want := uint64(1); want <= 3; want++ {
		if v, err := c.Increment(); err != nil || v != want {
			t.Fatalf("Increment = %d, %v; want %d", v, err, want)
		}
	}
	if v, err := c.Read(); err != nil || v != 3 {
		t.Fatalf("Read = %d, %v", v, err)
	}
	// Foreign or tampered content is refused, never reset.
	for name, bad := range map[string][]byte{
		"empty":     {},
		"short":     []byte(counterMagic),
		"magic":     append([]byte("coffer-ctr-v2\x00"), 0, 0, 0, 0, 0, 0, 0, 9),
		"v3":        append([]byte("coffer-ctr-v3\x00"), 0, 0, 0, 0, 0, 0, 0, 9),
		"long":      append(encodeCounter(5), 0),
		"plaintext": []byte("12345"),
	} {
		m := &memStore{v: bad, found: true}
		if _, err := newCounter(m).Read(); err == nil {
			t.Errorf("%s: Read accepted it", name)
		}
		if _, err := newCounter(m).Increment(); err == nil {
			t.Errorf("%s: Increment accepted it", name)
		}
		if !bytes.Equal(m.v, bad) {
			t.Errorf("%s: Increment rewrote refused content", name)
		}
	}
	m = &memStore{v: encodeCounter(^uint64(0)), found: true}
	if _, err := newCounter(m).Increment(); err == nil {
		t.Error("Increment past 2^64-1 succeeded")
	}
	m = &memStore{v: encodeCounter(7), found: true, putErr: errors.New("disk full")}
	if _, err := newCounter(m).Increment(); err == nil {
		t.Error("Increment hid a write error")
	}
}

func TestOSErrMapping(t *testing.T) {
	cases := []struct {
		dom  int
		code int64
		want error
	}{
		{domOSStatus, errSecUserCanceled, hw.ErrDenied},
		{domOSStatus, errSecAuthFailed, hw.ErrDenied},
		{domOSStatus, errSecItemNotFound, hw.ErrHardwareGone},
		{domOSStatus, errSecInteractionNotAllowed, hw.ErrUnavailable},
		{domOSStatus, errSecMissingEntitlement, errMissingEntitlement},
		{domLA, laUserCancel, hw.ErrDenied},
		{domLA, laSystemCancel, hw.ErrDenied},
		{domLA, laAppCancel, hw.ErrDenied},
		{domLA, -5, hw.ErrUnavailable},    // passcodeNotSet
		{domLA, -1004, hw.ErrUnavailable}, // notInteractive
		{domTK, tkCanceledByUser, hw.ErrDenied},
		{domTK, tkObjectNotFound, hw.ErrHardwareGone},
		{domOther, 42, hw.ErrUnavailable},
	}
	for _, c := range cases {
		if err := osErr("op", c.dom, c.code, hw.ErrHardwareGone); !errors.Is(err, c.want) {
			t.Errorf("osErr(%d, %d) = %v, want %v", c.dom, c.code, err, c.want)
		}
	}
	if err := osErr("op", domOSStatus, errSecMissingEntitlement, nil); !errors.Is(err, hw.ErrUnavailable) {
		t.Errorf("missing entitlement = %v, want ErrUnavailable too", err)
	}
}

func TestDecodeEvent(t *testing.T) {
	if decodeEvent('L') != EventScreenLock || decodeEvent('S') != EventSleep || decodeEvent('x') != "" {
		t.Fatal("decodeEvent mapping")
	}
}
