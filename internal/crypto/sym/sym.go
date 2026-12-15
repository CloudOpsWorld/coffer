// Package sym wraps the symmetric primitives coffer uses: AES-256-GCM,
// HKDF-SHA-256 and Argon2id.
package sym

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// ErrAuth is returned by Open for any authentication or format failure.
var ErrAuth = errors.New("sym: authentication failed")

const (
	keyLen   = 32
	nonceLen = 12
	// maxPlaintext is AES-GCM's own limit for one message under one nonce
	// (NIST SP 800-38D: 2^39-256 bits); crypto/cipher panics past it.
	maxPlaintext = (1<<32 - 2) * aes.BlockSize
)

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("sym: key must be %d bytes", keyLen)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts plaintext with AES-256-GCM under key, binding aad. The random
// 12-byte nonce is prepended to the returned ciphertext. A plaintext over
// AES-GCM's limit is refused with an error.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(plaintext) > maxPlaintext {
		return nil, errors.New("sym: plaintext too large for AES-GCM")
	}
	out := make([]byte, nonceLen, nonceLen+len(plaintext)+g.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, fmt.Errorf("sym: nonce: %w", err)
	}
	return g.Seal(out, out[:nonceLen], plaintext, aad), nil
}

// Open reverses Seal. Any failure (bad key, short input, tampering, wrong aad)
// yields exactly ErrAuth.
func Open(key, sealed, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, ErrAuth
	}
	if len(sealed) < nonceLen+g.Overhead() {
		return nil, ErrAuth
	}
	pt, err := g.Open(nil, sealed[:nonceLen], sealed[nonceLen:], aad)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}
