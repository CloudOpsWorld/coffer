// Package recovery implements the coffer recovery key: 32 random bytes shown
// as RFC 4648 base32 (no padding) in groups of 4, followed by a 4-character
// checksum group (first 20 bits of SHA-256(seed)). The seed deterministically
// yields an X-Wing KEM key (for the recovery and transfer slots) and the
// Ed25519 backup-signing key.
package recovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"

	"coffer/internal/crypto/sym"
	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
)

var (
	// ErrChecksum is returned by Parse when the checksum group does not match.
	ErrChecksum = errors.New("recovery: checksum mismatch")
	// ErrFormat is returned by Parse for input that is not a recovery key.
	ErrFormat = errors.New("recovery: malformed recovery key")
)

const (
	seedChars     = 52 // ceil(32*8/5)
	checksumChars = 4  // 20 bits
	groupLen      = 4
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Key is a recovery key. Its String form is the only secret Stringer in
// coffer and must only ever be shown to the user once.
type Key struct{ seed [32]byte }

// Generate returns a new random recovery key.
func Generate() (*Key, error) {
	k := &Key{}
	if _, err := rand.Read(k.seed[:]); err != nil {
		return nil, err
	}
	return k, nil
}

func checksum(seed []byte) string {
	h := sha256.Sum256(seed)
	// The first 4 base32 chars of h[0:3] encode exactly its first 20 bits.
	return b32.EncodeToString(h[:3])[:checksumChars]
}

// String returns the display form, e.g. "ABCD-EFGH-…-WXYZ" (13 data groups
// plus one checksum group). It contains the secret.
func (k *Key) String() string {
	flat := b32.EncodeToString(k.seed[:]) + checksum(k.seed[:])
	var sb strings.Builder
	for i := 0; i < len(flat); i += groupLen {
		if i > 0 {
			sb.WriteByte('-')
		}
		sb.WriteString(flat[i : i+groupLen])
	}
	return sb.String()
}

// Parse decodes a recovery key. It is case-insensitive and ignores spaces,
// tabs and dashes. A wrong checksum yields ErrChecksum; anything else that is
// not a canonical recovery key yields ErrFormat. Errors never contain s.
func Parse(s string) (*Key, error) {
	flat := make([]byte, 0, seedChars+checksumChars)
	defer func() { secmem.Wipe(flat[:cap(flat)]) }()
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '-' || c == '\t':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		if len(flat) == cap(flat) {
			return nil, ErrFormat
		}
		flat = append(flat, c)
	}
	if len(flat) != seedChars+checksumChars {
		return nil, ErrFormat
	}
	k := &Key{}
	n, err := b32.Decode(k.seed[:], flat[:seedChars])
	if err != nil || n != len(k.seed) {
		k.Wipe()
		return nil, ErrFormat
	}
	// encoding/base32 ignores the 4 unused trailing bits of the last char;
	// insist on the canonical encoding so each key has exactly one spelling.
	canon := make([]byte, seedChars)
	b32.Encode(canon, k.seed[:])
	ok := subtle.ConstantTimeCompare(canon, flat[:seedChars])
	secmem.Wipe(canon)
	if ok != 1 {
		k.Wipe()
		return nil, ErrFormat
	}
	want := checksum(k.seed[:])
	if subtle.ConstantTimeCompare([]byte(want), flat[seedChars:]) != 1 {
		k.Wipe()
		return nil, ErrChecksum
	}
	return k, nil
}

// KEM returns the X-Wing private key derived from the recovery seed.
func (k *Key) KEM() *xwing.PrivateKey {
	priv, err := xwing.NewKeyFromSeed(k.seed[:])
	if err != nil {
		panic("recovery: xwing key from 32-byte seed: " + err.Error()) // unreachable
	}
	return priv
}

// SigningKey returns the Ed25519 backup-signing key,
// ed25519.NewKeyFromSeed(HKDF(seed, "coffer backup-sign v1")).
func (k *Key) SigningKey() ed25519.PrivateKey {
	s := sym.Derive(k.seed[:], "coffer backup-sign v1")
	defer secmem.Wipe(s)
	return ed25519.NewKeyFromSeed(s)
}

// Wipe zeroes the seed.
func (k *Key) Wipe() { secmem.Wipe(k.seed[:]) }

// Wrap encapsulates to kemPub and seals vdk under
// HKDF(ss, "coffer slot v1") with aad. The result is ct ‖ sealed.
func Wrap(kemPub []byte, vdk []byte, aad []byte) ([]byte, error) {
	ss, ct, err := xwing.Encapsulate(kemPub)
	if err != nil {
		return nil, err
	}
	key := sym.Derive(ss, "coffer slot v1")
	secmem.Wipe(ss)
	defer secmem.Wipe(key)
	sealed, err := sym.Seal(key, vdk, aad)
	if err != nil {
		return nil, err
	}
	return append(ct, sealed...), nil
}

// Unwrap reverses Wrap. Any failure (wrong key, tampering, wrong aad,
// truncation) yields sym.ErrAuth.
func Unwrap(priv *xwing.PrivateKey, blob, aad []byte) ([]byte, error) {
	if priv == nil || len(blob) < xwing.CiphertextSize {
		return nil, sym.ErrAuth
	}
	ss, err := priv.Decapsulate(blob[:xwing.CiphertextSize])
	if err != nil {
		return nil, sym.ErrAuth
	}
	key := sym.Derive(ss, "coffer slot v1")
	secmem.Wipe(ss)
	defer secmem.Wipe(key)
	return sym.Open(key, blob[xwing.CiphertextSize:], aad)
}
