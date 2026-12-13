package machw

// Pure-Go tests of the handle format (handle.go): they run on every
// platform.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"coffer/internal/hw"
)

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

// requestHandle is an enrollment-request-key handle with prefix reqPrefix
// for vault id id.
func requestHandle(t *testing.T, reqPrefix string, id []byte) *seHandle {
	t.Helper()
	h := testHandle(t, reqPrefix, kindPermanent)
	h.vaultID = bytes.Clone(id)
	h.label = reqPrefix + hex.EncodeToString(id) + "-" + strings.Repeat("01", enrollIDLen)
	return h
}

// F-A handoff (A-02 hardening): request-key handles carry their own prefix
// and the pending vault id; vault-key parsing refuses them, and request
// parsing refuses everything else.
func TestRequestHandles(t *testing.T) {
	for _, prefix := range []string{VaultKeyPrefix, VaultKeyPrefix + "test-"} {
		reqPrefix := requestPrefixFor(prefix)
		if !strings.HasPrefix(reqPrefix, RequestKeyPrefix) || strings.HasPrefix(reqPrefix, VaultKeyPrefix) {
			t.Fatalf("request prefix %q", reqPrefix)
		}
		req := requestHandle(t, reqPrefix, hw.PendingEnrollKeyID()).encode()
		vlt := testHandle(t, prefix, kindPermanent).encode()
		forged := requestHandle(t, reqPrefix, bytes.Repeat([]byte{0xab}, vaultIDLen)).encode()

		if h, err := parseAny(req, prefix, reqPrefix); err != nil || !strings.HasPrefix(h.label, reqPrefix) {
			t.Fatalf("parseAny(request) = %v, %v", h, err)
		}
		if h, err := parseAny(vlt, prefix, reqPrefix); err != nil || !strings.HasPrefix(h.label, prefix) {
			t.Fatalf("parseAny(vault) = %v, %v", h, err)
		}
		if _, err := parseRequest(req, reqPrefix); err != nil {
			t.Fatalf("parseRequest(request): %v", err)
		}
		for name, raw := range map[string][]byte{"vault key": vlt, "other vault id": forged, "garbage": []byte("x")} {
			if _, err := parseRequest(raw, reqPrefix); err == nil {
				t.Errorf("parseRequest accepted a %s handle", name)
			}
		}
		if _, err := parseAny(forged, prefix, reqPrefix); err == nil {
			t.Error("parseAny accepted a request-prefix handle with another vault id")
		}
		if _, err := parseHandle(req, prefix); err == nil {
			t.Error("vault-key parsing accepted a request key")
		}
	}
}
