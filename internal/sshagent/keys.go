package sshagent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"

	"coffer/internal/secmem"
)

// Key kinds accepted by Generate.
const (
	KindEd25519   = "ed25519"
	KindECDSAP256 = "ecdsa-p256"
	KindRSA4096   = "rsa-4096"
)

var (
	// ErrUnsupportedKey: a key type or kind coffer does not handle.
	ErrUnsupportedKey = errors.New("sshagent: unsupported key type")
	// ErrPassphraseRequired: Import was given an encrypted key and no passphrase.
	ErrPassphraseRequired = errors.New("sshagent: the private key is encrypted; a passphrase is required")
	// ErrBadKey: the input is not a parseable private key (or the passphrase is wrong).
	ErrBadKey = errors.New("sshagent: cannot parse private key (wrong passphrase or unsupported format)")
)

// Generate creates a new key of kind (ed25519 | ecdsa-p256 | rsa-4096) and
// returns its private half as an unencrypted OpenSSH PEM (the vault encrypts
// it; the caller wipes it) and its public half as an authorized_keys line
// without comment.
func Generate(kind string) (priv []byte, pub string, err error) {
	var k crypto.PrivateKey
	switch kind {
	case KindEd25519:
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		k = sk
	case KindECDSAP256:
		sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		k = sk
	case KindRSA4096:
		sk, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, "", err
		}
		k = sk
	default:
		return nil, "", fmt.Errorf("%w: %q (want %s, %s or %s)", ErrUnsupportedKey, kind, KindEd25519, KindECDSAP256, KindRSA4096)
	}
	defer wipeKey(k)
	return encode(k)
}

// Import parses an OpenSSH, PKCS#8 or PKCS#1/SEC1 PEM private key, decrypting
// it with passphrase if it is encrypted, and re-encodes it as an unencrypted
// OpenSSH PEM for storage. The caller still owns (and wipes) pemBytes and
// passphrase; the returned priv must be wiped too.
func Import(pemBytes []byte, passphrase []byte) (priv []byte, pub string, err error) {
	if blk, _ := pem.Decode(pemBytes); blk != nil {
		defer secmem.Wipe(blk.Bytes)
		if blk.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, "", fmt.Errorf("%w: encrypted PKCS#8; convert it to an OpenSSH key first with: ssh-keygen -p -f <file>", ErrUnsupportedKey)
		}
	}
	// Unencrypted first, so a passphrase given for a plain key is ignored.
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	var pm *ssh.PassphraseMissingError
	if errors.As(err, &pm) {
		if len(passphrase) == 0 {
			return nil, "", ErrPassphraseRequired
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
	}
	if err != nil {
		return nil, "", ErrBadKey // parse errors may quote input bytes: never pass them on
	}
	k, err := normalize(raw)
	if err != nil {
		wipeKey(raw)
		return nil, "", err
	}
	defer wipeKey(k)
	return encode(k)
}

// normalize maps parser outputs onto the key types coffer stores and signs
// with: *rsa.PrivateKey, *ecdsa.PrivateKey (P-256/384/521), ed25519.PrivateKey.
func normalize(raw any) (crypto.PrivateKey, error) {
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		return *k, nil
	case ed25519.PrivateKey:
		return k, nil
	case *rsa.PrivateKey:
		return k, nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return k, nil
		}
	}
	return nil, ErrUnsupportedKey
}

func encode(k crypto.PrivateKey) ([]byte, string, error) {
	blk, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		return nil, "", fmt.Errorf("sshagent: encode private key: %w", err)
	}
	priv := pem.EncodeToMemory(blk)
	secmem.Wipe(blk.Bytes)
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		secmem.Wipe(priv)
		return nil, "", fmt.Errorf("sshagent: public key: %w", err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return priv, pub, nil
}

// parsePrivate parses a stored (unencrypted OpenSSH PEM) private key.
func parsePrivate(pemBytes []byte) (crypto.PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		return nil, ErrBadKey
	}
	k, err := normalize(raw)
	if err != nil {
		wipeKey(raw)
		return nil, err
	}
	return k, nil
}

// ParsePublic parses an authorized_keys line (as stored in Fields["public"]).
func ParsePublic(line string) (ssh.PublicKey, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return pk, err
}

// wipeKey zeroes private key material in place. Best effort: big.Int
// arithmetic may have left copies elsewhere on the heap, and Go's crypto
// packages may cache derived values.
func wipeKey(k any) {
	switch k := k.(type) {
	case ed25519.PrivateKey:
		secmem.Wipe(k)
	case *ed25519.PrivateKey:
		if k != nil {
			secmem.Wipe(*k)
		}
	case *ecdsa.PrivateKey:
		if k != nil {
			wipeInt(k.D)
		}
	case *rsa.PrivateKey:
		if k != nil {
			wipeInt(k.D)
			for _, p := range k.Primes {
				wipeInt(p)
			}
			wipeInt(k.Precomputed.Dp)
			wipeInt(k.Precomputed.Dq)
			wipeInt(k.Precomputed.Qinv)
		}
	}
}

func wipeInt(n *big.Int) {
	if n == nil {
		return
	}
	clear(n.Bits())
	n.SetInt64(0)
}
