package sym

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"

	"coffer/internal/secmem"
	"golang.org/x/crypto/argon2"
)

// KDFParams are the Argon2id parameters, stored in the vault header.
type KDFParams struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	Salt    []byte
}

// DefaultKDFParams returns the spec defaults (256 MiB, t=3, p=4) with a fresh
// 16-byte random salt.
func DefaultKDFParams() KDFParams {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic("sym: entropy source failed: " + err.Error())
	}
	return KDFParams{Memory: 256 * 1024, Time: 3, Threads: 4, Salt: salt}
}

// Passphrase derives a 32-byte key from pass with Argon2id.
func Passphrase(pass []byte, p KDFParams) []byte {
	return argon2.IDKey(pass, p.Salt, p.Time, p.Memory, p.Threads, 32)
}

// Derive returns a 32-byte HKDF-SHA-256 key from key (no salt) with info
// being info followed by each extra.
func Derive(key []byte, info string, extra ...[]byte) []byte {
	b := []byte(info)
	for _, e := range extra {
		b = append(b, e...)
	}
	out, err := hkdf.Key(sha256.New, key, nil, string(b), 32)
	if err != nil {
		panic("sym: hkdf: " + err.Error()) // only for oversize output; unreachable
	}
	return out
}

// KEK derives the key-encryption key from the hardware secret and the
// passphrase key. An empty hwSecret is allowed (passphrase-only fallback).
func KEK(hwSecret, passKey []byte) []byte {
	ikm := make([]byte, 0, len(hwSecret)+len(passKey))
	ikm = append(ikm, hwSecret...)
	ikm = append(ikm, passKey...)
	k := Derive(ikm, "coffer kek v1")
	secmem.Wipe(ikm)
	return k
}
