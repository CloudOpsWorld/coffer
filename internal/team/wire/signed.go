package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
)

const (
	// AlgEd25519 is the only signature algorithm.
	AlgEd25519 uint8 = 1

	sigPrefix = "coffer-team-v1"

	maxDomain     = 256
	maxBody       = 16 << 20
	maxSignedSize = maxBody + 1024
)

// Signed is a signed envelope. Signer is SHA-256 of the Ed25519 public key.
type Signed struct {
	Alg    uint8
	Signer [32]byte
	Domain string
	Body   []byte
	Sig    []byte
}

// KeyID returns SHA-256 of the public key.
func KeyID(pub ed25519.PublicKey) [32]byte { return sha256.Sum256(pub) }

// signedMessage is "coffer-team-v1" || U16(len(domain)) || domain || body.
// It reports false if the domain does not fit the u16 length.
func signedMessage(domain string, body []byte) ([]byte, bool) {
	if len(domain) > 0xffff {
		return nil, false
	}
	var e Enc
	e.Fixed([]byte(sigPrefix))
	e.U16(uint16(len(domain)))
	e.Fixed([]byte(domain))
	e.Fixed(body)
	return e.Out(), true
}

// Sign signs body under domain. It panics if domain is longer than 65535
// bytes; domains are fixed per-type constants.
func Sign(priv ed25519.PrivateKey, domain string, body []byte) Signed {
	msg, ok := signedMessage(domain, body)
	if !ok {
		panic("wire: domain too long")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return Signed{
		Alg:    AlgEd25519,
		Signer: KeyID(pub),
		Domain: domain,
		Body:   body,
		Sig:    ed25519.Sign(priv, msg),
	}
}

// Verify checks the algorithm, that pub is a valid key (ValidEd25519), that
// Signer is pub's key id, and the signature over the domain-separated
// message.
func (s Signed) Verify(pub ed25519.PublicKey) error {
	if s.Alg != AlgEd25519 {
		return ErrAlg
	}
	if !ValidEd25519(pub) || len(s.Sig) != ed25519.SignatureSize {
		return ErrBadSig
	}
	id := KeyID(pub)
	if subtle.ConstantTimeCompare(id[:], s.Signer[:]) != 1 {
		return ErrBadSig
	}
	msg, ok := signedMessage(s.Domain, s.Body)
	if !ok || !ed25519.Verify(pub, msg, s.Sig) {
		return ErrBadSig
	}
	return nil
}

// Marshal returns the canonical encoding of s.
func (s Signed) Marshal() []byte {
	var e Enc
	e.U8(s.Alg)
	e.Fixed(s.Signer[:])
	e.String(s.Domain)
	e.Bytes(s.Body)
	e.Bytes(s.Sig)
	return e.Out()
}

// UnmarshalSigned strictly decodes a Signed. It does not verify it.
func UnmarshalSigned(b []byte) (Signed, error) {
	d := NewDec(b, maxSignedSize)
	var s Signed
	s.Alg = d.U8()
	copy(s.Signer[:], d.Fixed(32))
	s.Domain = d.String(maxDomain)
	s.Body = d.Bytes(maxBody)
	s.Sig = d.Bytes(ed25519.SignatureSize)
	if err := d.Done(); err != nil {
		return Signed{}, err
	}
	return s, nil
}
