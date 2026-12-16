// Package identity is a member's team identity: an Ed25519 signing key and an
// X-Wing encryption seed, their fingerprint, and sealing of small secrets to a
// member's public key.
package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"slices"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/wire"
)

var (
	ErrPublic = errors.New("identity: malformed public identity")
	ErrOpen   = errors.New("identity: cannot open")
	ErrKey    = errors.New("identity: bad key")
)

const (
	fpDomain  = "coffer-team-fp"
	sealLabel = "coffer team seal\x00"
	nonceSize = 12

	// PublicSize is the size of an encoded Public: two u32 length prefixes
	// and the two keys.
	PublicSize = 2*4 + ed25519.PublicKeySize + xwing.PublicKeySize

	// SealOverhead is what SealTo adds to the plaintext: the KEM
	// ciphertext, the nonce and the GCM tag.
	SealOverhead = xwing.CiphertextSize + nonceSize + 16
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Identity holds private keys. Call Wipe when done.
type Identity struct {
	TeamID  [16]byte
	Sign    ed25519.PrivateKey
	EncSeed []byte // 32-byte X-Wing seed
}

// Public is the shareable half of an Identity.
type Public struct {
	Sign ed25519.PublicKey
	Enc  []byte // X-Wing public key (1216 bytes)
}

// New generates a fresh identity for a team.
func New(teamID [16]byte) (*Identity, error) {
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, xwing.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		secmem.Wipe(sk)
		return nil, err
	}
	return &Identity{TeamID: teamID, Sign: sk, EncSeed: seed}, nil
}

// Public returns the public identity. It returns the zero Public if the
// identity is malformed.
func (id *Identity) Public() Public {
	k, err := xwing.NewKeyFromSeed(id.EncSeed)
	if err != nil || len(id.Sign) != ed25519.PrivateKeySize {
		return Public{}
	}
	return Public{Sign: id.Sign.Public().(ed25519.PublicKey), Enc: k.Public()}
}

// Wipe zeroes the private bytes. It is safe on nil and idempotent. (The
// expanded keys inside crypto/mlkem and crypto/ecdh values created during
// Open or Public are not reachable and cannot be wiped from here.)
func (id *Identity) Wipe() {
	if id == nil {
		return
	}
	secmem.Wipe(id.Sign)
	secmem.Wipe(id.EncSeed)
}

// Marshal is the canonical encoding of p.
func (p Public) Marshal() []byte {
	var e wire.Enc
	e.Bytes(p.Sign)
	e.Bytes(p.Enc)
	return e.Out()
}

// Valid reports whether p has exact key lengths and a signing key that is
// canonical and not of small order (wire.ValidEd25519). It does not check
// that Enc accepts an encapsulation; teamlog does that when a member is
// added.
func (p Public) Valid() bool {
	return wire.ValidEd25519(p.Sign) && len(p.Enc) == xwing.PublicKeySize
}

// UnmarshalPublic decodes a Public, refusing trailing bytes and any p for
// which Valid is false.
func UnmarshalPublic(b []byte) (Public, error) {
	d := wire.NewDec(b, PublicSize)
	p := Public{Sign: d.Bytes(ed25519.PublicKeySize), Enc: d.Bytes(xwing.PublicKeySize)}
	if err := d.Done(); err != nil {
		return Public{}, err
	}
	if !p.Valid() {
		return Public{}, ErrPublic
	}
	return p, nil
}

// Fingerprint is the first 20 bytes of SHA-256("coffer-team-fp" ‖ teamID ‖
// p.Marshal()) in unpadded base32: four groups of eight characters joined by
// "-" (the same base32 alphabet as the enrollment fingerprint).
func Fingerprint(teamID [16]byte, p Public) string {
	h := sha256.New()
	h.Write([]byte(fpDomain))
	h.Write(teamID[:])
	h.Write(p.Marshal())
	s := b32.EncodeToString(h.Sum(nil)[:20]) // 32 characters
	return s[0:8] + "-" + s[8:16] + "-" + s[16:24] + "-" + s[24:32]
}

// sealAEAD derives the AES-256-GCM key for (ss, info) and returns the AEAD.
// The derived key is wiped before return (AES keeps its own expanded
// schedule, which cannot be wiped from here).
func sealAEAD(ss []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, ss, nil, sealLabel+info, 32)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(key)
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// SealTo encrypts plain to an X-Wing public key. The result is
// KEM ciphertext (1120) ‖ nonce (12) ‖ AES-256-GCM ciphertext; the KEM
// ciphertext and the recipient key are bound as additional data.
func SealTo(recipientEnc []byte, info string, plain []byte) ([]byte, error) {
	ss, ct, err := xwing.Encapsulate(recipientEnc)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(ss)
	gcm, err := sealAEAD(ss, info)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct)+nonceSize, len(ct)+nonceSize+len(plain)+gcm.Overhead())
	copy(out, ct)
	if _, err := rand.Read(out[len(ct):]); err != nil {
		return nil, err
	}
	return gcm.Seal(out, out[len(ct):], plain, slices.Concat(ct, recipientEnc)), nil
}

// Open decrypts a SealTo output addressed to this identity.
func (id *Identity) Open(info string, sealed []byte) ([]byte, error) {
	return OpenSeed(id.EncSeed, info, sealed)
}

// OpenSeed decrypts a SealTo output addressed to the X-Wing key of seed (an
// identity's EncSeed or a group key's seed). A seal it cannot open is
// ErrOpen; a seed that is not 32 bytes is xwing's error.
func OpenSeed(seed []byte, info string, sealed []byte) ([]byte, error) {
	if len(sealed) < SealOverhead {
		return nil, ErrOpen
	}
	k, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	ct := sealed[:xwing.CiphertextSize]
	ss, err := k.Decapsulate(ct)
	if err != nil {
		return nil, ErrOpen
	}
	defer secmem.Wipe(ss)
	gcm, err := sealAEAD(ss, info)
	if err != nil {
		return nil, err
	}
	nonce := sealed[xwing.CiphertextSize : xwing.CiphertextSize+nonceSize]
	plain, err := gcm.Open(nil, nonce, sealed[xwing.CiphertextSize+nonceSize:], slices.Concat(ct, k.Public()))
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}
