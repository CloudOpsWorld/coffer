// Package xwing implements the X-Wing hybrid post-quantum KEM
// (ML-KEM-768 + X25519 with a SHA3-256 combiner) as specified in
// draft-connolly-cfrg-xwing-kem-11
// (https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt).
//
// ML-KEM-768 comes from the standard library's crypto/mlkem and X25519 from
// crypto/ecdh; this package only performs key expansion, splitting and the
// combiner.
//
// Deviation from the draft: crypto/ecdh rejects an X25519 shared secret of
// all zeroes (a low-order ct_X / pk_X), so Decapsulate and Encapsulate return
// an error in that case where the draft's pseudocode would continue. The
// offending value is attacker-chosen public data, so the error reveals nothing
// secret.
package xwing

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"

	"coffer/internal/secmem"
)

const (
	// SeedSize is the size of an X-Wing decapsulation key (seed).
	SeedSize = 32
	// PublicKeySize is the size of an X-Wing encapsulation key.
	PublicKeySize = 1216
	// CiphertextSize is the size of an X-Wing ciphertext.
	CiphertextSize = 1120
	// SharedSecretSize is the size of the combined shared secret.
	SharedSecretSize = 32

	mlkemPublicKeySize  = mlkem.EncapsulationKeySize768 // 1184
	mlkemCiphertextSize = mlkem.CiphertextSize768       // 1088
	x25519Size          = 32
)

// xwingLabel is "\./" ‖ "/^\" (hex 5c2e2f2f5e5c), draft §5.3.
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

var (
	errSeedSize       = errors.New("xwing: seed must be 32 bytes")
	errPublicKeySize  = errors.New("xwing: public key must be 1216 bytes")
	errCiphertextSize = errors.New("xwing: ciphertext must be 1120 bytes")
	errPublicKey      = errors.New("xwing: invalid public key")
	errX25519         = errors.New("xwing: X25519 failed")
)

// PrivateKey is an expanded X-Wing decapsulation key.
type PrivateKey struct {
	dkM *mlkem.DecapsulationKey768
	skX *ecdh.PrivateKey
	pkX []byte // 32 bytes
	pk  []byte // pk_M ‖ pk_X, 1216 bytes
}

// NewKeyFromSeed derives the X-Wing key pair from a 32-byte seed
// (GenerateKeyPairDerand / expandDecapsulationKey, draft §5.2).
func NewKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errSeedSize
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	defer secmem.Wipe(expanded)

	// ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64]);
	// crypto/mlkem takes the 64-byte d ‖ z seed.
	dkM, err := mlkem.NewDecapsulationKey768(expanded[0:64])
	if err != nil {
		return nil, err
	}
	skX, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, err
	}
	pkX := skX.PublicKey().Bytes()
	pk := make([]byte, 0, PublicKeySize)
	pk = append(pk, dkM.EncapsulationKey().Bytes()...)
	pk = append(pk, pkX...)
	return &PrivateKey{dkM: dkM, skX: skX, pkX: pkX, pk: pk}, nil
}

// Public returns a copy of the 1216-byte encapsulation key.
func (k *PrivateKey) Public() []byte {
	return append([]byte(nil), k.pk...)
}

// combiner is SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel), draft §5.3.
func combiner(ssM, ssX, ctX, pkX []byte) []byte {
	buf := make([]byte, 0, 32*4+len(xwingLabel))
	buf = append(buf, ssM...)
	buf = append(buf, ssX...)
	buf = append(buf, ctX...)
	buf = append(buf, pkX...)
	buf = append(buf, xwingLabel...)
	ss := sha3.Sum256(buf)
	secmem.Wipe(buf)
	return ss[:]
}

// Encapsulate generates a fresh shared secret for pub and returns it with the
// 1120-byte ciphertext (draft §5.4).
func Encapsulate(pub []byte) (sharedSecret, ciphertext []byte, err error) {
	if len(pub) != PublicKeySize {
		return nil, nil, errPublicKeySize
	}
	pkM, pkXb := pub[:mlkemPublicKeySize], pub[mlkemPublicKeySize:]

	ekM, err := mlkem.NewEncapsulationKey768(pkM) // includes the FIPS 203 §7.2 check
	if err != nil {
		return nil, nil, errPublicKey
	}
	pkX, err := ecdh.X25519().NewPublicKey(pkXb)
	if err != nil {
		return nil, nil, errPublicKey
	}
	ekX, err := ecdh.X25519().GenerateKey(rand.Reader) // ek_X = random(32)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()
	ssX, err := ekX.ECDH(pkX)
	if err != nil {
		return nil, nil, errX25519
	}
	defer secmem.Wipe(ssX)

	ssM, ctM := ekM.Encapsulate()
	defer secmem.Wipe(ssM)

	ct := make([]byte, 0, CiphertextSize)
	ct = append(ct, ctM...)
	ct = append(ct, ctX...)
	return combiner(ssM, ssX, ctX, pkXb), ct, nil
}

// Decapsulate recovers the shared secret from a 1120-byte ciphertext
// (draft §5.5). A tampered ML-KEM ciphertext yields an unrelated shared secret
// without error (implicit rejection).
func (k *PrivateKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != CiphertextSize {
		return nil, errCiphertextSize
	}
	ctM, ctXb := ct[:mlkemCiphertextSize], ct[mlkemCiphertextSize:]

	ssM, err := k.dkM.Decapsulate(ctM)
	if err != nil {
		return nil, errCiphertextSize // only on length mismatch; unreachable
	}
	defer secmem.Wipe(ssM)

	ctX, err := ecdh.X25519().NewPublicKey(ctXb)
	if err != nil {
		return nil, errX25519
	}
	ssX, err := k.skX.ECDH(ctX)
	if err != nil {
		return nil, errX25519
	}
	defer secmem.Wipe(ssX)

	return combiner(ssM, ssX, ctXb, k.pkX), nil
}
