// No build tag: like point.go, the device-slot handle format is pure Go,
// so it compiles and is tested on every platform (including Windows).

package machw

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"coffer/internal/hw"
)

const (
	// VaultKeyPrefix starts every SE vault key's tag/label. Delete refuses
	// any handle whose label does not carry it.
	VaultKeyPrefix = "coffer-vault-"
	// RequestKeyPrefix starts the label of an enrollment-request key (one
	// enrolled for hw.PendingEnrollKeyID). Only DeleteRequestKey deletes
	// such keys, and it deletes nothing else (audit A-02 hardening).
	RequestKeyPrefix = "coffer-enroll-"

	vaultIDLen  = 16 // the vault's vault_id length (internal/vault)
	enrollIDLen = 8  // random per-enrollment suffix
	pointLen    = 65 // uncompressed P-256 point

	kindPermanent = 'p'
	kindEphemeral = 'e'
)

// requestPrefixFor is the request-key prefix that goes with the vault-key
// prefix (a test prefix "coffer-vault-test-" gives "coffer-enroll-test-").
func requestPrefixFor(prefix string) string {
	return RequestKeyPrefix + strings.TrimPrefix(prefix, VaultKeyPrefix)
}

// seHandle is a parsed device-slot handle (see the se.m.go file comment).
type seHandle struct {
	label   string
	vaultID []byte
	kind    byte
	peer    []byte // 65-byte uncompressed P-256 point
	sePub   []byte // 65-byte uncompressed P-256 point
}

func (h *seHandle) encode() []byte {
	var b strings.Builder
	b.WriteString(h.label)
	b.WriteByte(':')
	b.WriteByte(h.kind)
	b.WriteByte(':')
	b.WriteString(hex.EncodeToString(h.peer))
	b.WriteByte(':')
	b.WriteString(hex.EncodeToString(h.sePub))
	return []byte(b.String())
}

func handleLen(prefix string) int {
	// label ‖ ":" kind ":" ‖ peer hex ‖ ":" ‖ SE public key hex
	return len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen + 3 + 2*pointLen + 1 + 2*pointLen
}

// parseAny parses a vault-key handle (prefix) or an enrollment-request-key
// handle (reqPrefix).
func parseAny(raw []byte, prefix, reqPrefix string) (*seHandle, error) {
	if bytes.HasPrefix(raw, []byte(reqPrefix)) {
		return parseRequest(raw, reqPrefix)
	}
	return parseHandle(raw, prefix)
}

// parseRequest parses an enrollment-request-key handle: the request prefix
// and the vault id hw.PendingEnrollKeyID, nothing else.
func parseRequest(raw []byte, reqPrefix string) (*seHandle, error) {
	h, err := parseHandle(raw, reqPrefix)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(h.vaultID, hw.PendingEnrollKeyID()) {
		return nil, errors.New("machw: bad device handle: an enrollment-request key label with another vault id")
	}
	return h, nil
}

// parseHandle strictly parses a device-slot handle (attacker-controlled
// header data): exact length, the prefix, lowercase hex everywhere, a
// known kind, and two valid P-256 points (crypto/ecdh rejects anything
// not on the curve, the point at infinity and compressed forms).
func parseHandle(raw []byte, prefix string) (*seHandle, error) {
	bad := func(why string) error { return fmt.Errorf("machw: bad device handle: %s", why) }
	want := handleLen(prefix)
	if len(raw) > hw.MaxHandleLen || len(raw) != want {
		return nil, bad(fmt.Sprintf("%d bytes, want %d", len(raw), want))
	}
	if !bytes.HasPrefix(raw, []byte(prefix)) {
		return nil, bad("not a coffer vault key")
	}
	rest := raw[len(prefix):]
	idHex := rest[:2*vaultIDLen]
	rest = rest[2*vaultIDLen:]
	if rest[0] != '-' || !lowerHex(idHex) || !lowerHex(rest[1:1+2*enrollIDLen]) {
		return nil, bad("malformed key label")
	}
	labelEnd := len(prefix) + 2*vaultIDLen + 1 + 2*enrollIDLen
	rest = rest[1+2*enrollIDLen:]
	if rest[0] != ':' || rest[2] != ':' || rest[3+2*pointLen] != ':' {
		return nil, bad("malformed separators")
	}
	kind := rest[1]
	if kind != kindPermanent && kind != kindEphemeral {
		return nil, bad("unknown key kind")
	}
	peerHex := rest[3 : 3+2*pointLen]
	pubHex := rest[4+2*pointLen:]
	if !lowerHex(peerHex) || !lowerHex(pubHex) {
		return nil, bad("malformed points")
	}
	id := make([]byte, vaultIDLen)
	peer := make([]byte, pointLen)
	sePub := make([]byte, pointLen)
	for _, d := range []struct{ dst, src []byte }{{id, idHex}, {peer, peerHex}, {sePub, pubHex}} {
		if _, err := hex.Decode(d.dst, d.src); err != nil {
			return nil, bad("malformed hex")
		}
	}
	for _, pt := range [][]byte{peer, sePub} {
		if _, err := ecdh.P256().NewPublicKey(pt); err != nil {
			return nil, bad("not a P-256 point")
		}
	}
	return &seHandle{label: string(raw[:labelEnd]), vaultID: id, kind: kind, peer: peer, sePub: sePub}, nil
}

func lowerHex(b []byte) bool {
	for _, c := range b {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return len(b) > 0
}
