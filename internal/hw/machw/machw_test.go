//go:build darwin && cgo

// Not yet compiled or run — see scripts/mac-test.sh. (Written on a machine
// without a macOS SDK; run that script on a Mac before relying on it.)

package machw

// Tests that never prompt and never touch the Secure Enclave or the
// Keychain (plain `go test` must not; global constraints). The prompting
// tests are in realhw_test.go (build tag realhw + COFFER_REAL_HW=1).

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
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

func testPoint(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func testHandle(t *testing.T, prefix string, kind byte) *seHandle {
	t.Helper()
	id := bytes.Repeat([]byte{0xab}, vaultIDLen)
	return &seHandle{
		label:   prefix + strings.Repeat("ab", vaultIDLen) + "-" + strings.Repeat("01", enrollIDLen),
		vaultID: id,
		kind:    kind,
		peer:    testPoint(t),
		sePub:   testPoint(t),
	}
}

func TestHandleRoundTrip(t *testing.T) {
	for _, kind := range []byte{kindPermanent, kindEphemeral} {
		h := testHandle(t, VaultKeyPrefix, kind)
		raw := h.encode()
		if len(raw) != handleLen(VaultKeyPrefix) {
			t.Fatalf("encoded handle is %d bytes, handleLen says %d", len(raw), handleLen(VaultKeyPrefix))
		}
		got, err := parseHandle(raw, VaultKeyPrefix)
		if err != nil {
			t.Fatalf("parseHandle: %v", err)
		}
		if got.label != h.label || got.kind != kind || !bytes.Equal(got.vaultID, h.vaultID) ||
			!bytes.Equal(got.peer, h.peer) || !bytes.Equal(got.sePub, h.sePub) {
			t.Fatalf("round trip mismatch: %+v vs %+v", got, h)
		}
	}
}

func TestParseHandleStrict(t *testing.T) {
	good := testHandle(t, VaultKeyPrefix, kindPermanent).encode()
	mut := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	notOnCurve := testHandle(t, VaultKeyPrefix, kindPermanent)
	notOnCurve.peer[64] ^= 1
	labelEnd := len(VaultKeyPrefix) + 2*vaultIDLen + 1 + 2*enrollIDLen
	cases := map[string][]byte{
		"empty":           nil,
		"short":           good[:len(good)-1],
		"long":            append(bytes.Clone(good), '0'),
		"huge":            bytes.Repeat([]byte{'a'}, hw.MaxHandleLen+1),
		"uppercase hex":   mut(func(b []byte) []byte { b[len(VaultKeyPrefix)] = 'A'; return b }),
		"bad dash":        mut(func(b []byte) []byte { b[len(VaultKeyPrefix)+2*vaultIDLen] = '_'; return b }),
		"bad separator":   mut(func(b []byte) []byte { b[labelEnd] = ';'; return b }),
		"unknown kind":    mut(func(b []byte) []byte { b[labelEnd+1] = 'x'; return b }),
		"compressed peer": mut(func(b []byte) []byte { b[labelEnd+3] = '0'; b[labelEnd+4] = '2'; return b }),
		"not on curve":    notOnCurve.encode(),
		"nul in label":    mut(func(b []byte) []byte { b[3] = 0; return b }),
	}
	for name, raw := range cases {
		if _, err := parseHandle(raw, VaultKeyPrefix); err == nil {
			t.Errorf("%s: parseHandle accepted it", name)
		}
	}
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

// TestWatchStartClose registers and unregisters the sources (IOKit power,
// the observers); nothing prompts.
func TestWatchStartClose(t *testing.T) {
	w, err := WatchLockEvents()
	if err != nil {
		t.Fatalf("WatchLockEvents: %v", err)
	}
	done := make(chan struct{})
	go func() { w.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close hung")
	}
	for range w.C() { // closed after Close
	}
	w.Close() // idempotent
}
