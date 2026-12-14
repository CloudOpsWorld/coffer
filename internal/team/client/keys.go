package client

import (
	"crypto"
	"crypto/ed25519"
	"io"
	"slices"
	"sync"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// Keys holds a member's team secrets in memory: the identity's private
// keys and the current knock key. Every use runs under its mutex, CPU
// only (a signature, an X-Wing decapsulation, a copy), and never across
// I/O, so Wipe never waits for the network: it zeroes the keys at once,
// and every later use fails with ErrLocked. A TLS handshake signs through
// Signer, which takes the same path, so a lock during a handshake fails
// the handshake instead of racing with the wipe.
type Keys struct {
	mu           sync.Mutex
	id           *identity.Identity
	pub          identity.Public
	kid          [32]byte
	knock        []byte
	knockCreated int64
	dead         bool
}

// NewKeys takes ownership of id and knock (both wiped by Wipe).
func NewKeys(id *identity.Identity, knock []byte, knockCreated int64) *Keys {
	pub := id.Public()
	return &Keys{id: id, pub: pub, kid: wire.KeyID(pub.Sign), knock: knock, knockCreated: knockCreated}
}

// Public is the member's public identity.
func (k *Keys) Public() identity.Public { return k.pub }

// KeyID is the member's key id.
func (k *Keys) KeyID() [32]byte { return k.kid }

// TeamID is the identity's team.
func (k *Keys) TeamID() [16]byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.id == nil {
		return [16]byte{}
	}
	return k.id.TeamID
}

// Wipe zeroes every secret. CPU only; idempotent.
func (k *Keys) Wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.id.Wipe()
	secmem.Wipe(k.knock)
	k.dead = true
}

// Wiped reports whether Wipe ran.
func (k *Keys) Wiped() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.dead
}

// Zero reports whether every private byte is zero (tests: a lock wiped
// them).
func (k *Keys) Zero() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return allZero(k.id.Sign) && allZero(k.id.EncSeed) && allZero(k.knock)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// With runs fn with the identity, CPU only (no I/O, no waiting): fn must
// not keep the identity or slices of it.
func (k *Keys) With(fn func(id *identity.Identity) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dead {
		return ErrLocked
	}
	return fn(k.id)
}

// Sign signs body under domain.
func (k *Keys) Sign(domain string, body []byte) (wire.Signed, error) {
	var s wire.Signed
	err := k.With(func(id *identity.Identity) error {
		s = wire.Sign(id.Sign, domain, body)
		return nil
	})
	return s, err
}

// Open opens a SealTo output addressed to this member. The caller owns
// (and wipes) the result.
func (k *Keys) Open(info string, sealed []byte) ([]byte, error) {
	var out []byte
	err := k.With(func(id *identity.Identity) error {
		var err error
		out, err = id.Open(info, sealed)
		return err
	})
	return out, err
}

// Knock returns a copy of the current knock key and its creation time; the
// caller wipes it.
func (k *Keys) Knock() ([]byte, int64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dead {
		return nil, 0, ErrLocked
	}
	return slices.Clone(k.knock), k.knockCreated, nil
}

// SetKnock replaces the knock key with key (taking ownership) if it is
// newer than the current one; it reports whether it did. An older key is
// wiped.
func (k *Keys) SetKnock(key []byte, created int64) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dead || created <= k.knockCreated && len(k.knock) > 0 {
		secmem.Wipe(key)
		return false
	}
	secmem.Wipe(k.knock)
	k.knock, k.knockCreated = key, created
	return true
}

// Signer is the identity's signing key as a crypto.Signer for TLS: each
// signature runs under the holder's mutex and fails once it is wiped.
func (k *Keys) Signer() crypto.Signer { return keySigner{k} }

type keySigner struct{ k *Keys }

func (s keySigner) Public() crypto.PublicKey { return s.k.pub.Sign }

func (s keySigner) Sign(r io.Reader, msg []byte, o crypto.SignerOpts) ([]byte, error) {
	var sig []byte
	err := s.k.With(func(id *identity.Identity) error {
		var err error
		sig, err = ed25519.PrivateKey(id.Sign).Sign(r, msg, o)
		return err
	})
	return sig, err
}
