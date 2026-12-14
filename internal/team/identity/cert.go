package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"

	"coffer/internal/team/wire"
)

// SelfCertDER returns the DER of a self-issued certificate for priv, valid for 10 years,
// whose subject is the key id (first 16 bytes of SHA-256 of the public key,
// hex). Peers never validate it as a certificate; only its key is used (see
// CertKey). The transport wraps the DER in a tls.Certificate; this package
// imports no network code and is checked against the verified team state.
//
// priv is an ed25519.PrivateKey or any crypto.Signer whose public key is
// Ed25519 (the team client's key holder, which a lock can wipe while a
// handshake waits).
func SelfCertDER(priv crypto.Signer) ([]byte, error) {
	if k, ok := priv.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: signing key length %d", ErrKey, len(k))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: not an Ed25519 signer", ErrKey)
	}
	kid := wire.KeyID(pub)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hex.EncodeToString(kid[:16])},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
}

// CertKey returns the Ed25519 public key of a DER certificate. It checks
// nothing else about the certificate.
func CertKey(raw []byte) (ed25519.PublicKey, error) {
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	k, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: certificate key is not Ed25519", ErrKey)
	}
	return k, nil
}
