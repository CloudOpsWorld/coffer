// Package sshagent serves the SSH agent protocol from vault ssh-key items.
// It holds no keys: every List asks the Backend for the current ssh-key
// items, and every signature goes through Backend.UseSSHKey (policy gate,
// presence, keyed audit), after which the private key is parsed, used once
// and wiped.
package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Backend is what the agent daemon (agent.Server) provides.
type Backend interface {
	// SSHKeys returns the metadata (no secrets) of all ssh-key items, or an
	// error (e.g. locked).
	SSHKeys(r policy.Requester) ([]vault.Item, error)
	// UseSSHKey authorises requester r to sign with item id (policy gate,
	// presence prompt) and reveals its private key, writing a keyed ssh-sign
	// audit event that records fingerprint. The caller wipes the secret.
	UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester) (vault.Item, []byte, error)
}

// ErrNotSupported is returned for key management requests: keys are added
// and removed with coffer itself.
var ErrNotSupported = errors.New("coffer ssh agent: not supported, use coffer")

// ErrSHA1 is returned for an RSA signature request without the rsa-sha2-256
// or rsa-sha2-512 flag (that would be an ssh-rsa SHA-1 signature).
var ErrSHA1 = errors.New("coffer ssh agent: ssh-rsa (SHA-1) signatures are refused; use rsa-sha2-256/512")

// ErrUnknownKey: the requested key is not an ssh-key item in the vault.
var ErrUnknownKey = errors.New("coffer ssh agent: key not found")

// ErrKeyMismatch: the item's private key is not the requested public key.
var ErrKeyMismatch = errors.New("coffer ssh agent: stored private key does not match the requested public key")

type sshAgent struct {
	ctx context.Context
	b   Backend
	r   policy.Requester
}

// New returns an agent for one client connection. r is the connecting
// process as identified by the OS; ctx bounds presence prompts.
func New(ctx context.Context, b Backend, r policy.Requester) xagent.ExtendedAgent {
	return &sshAgent{ctx: ctx, b: b, r: r}
}

// List returns the public keys of the vault's ssh-key items (comment: item
// name). While the vault is locked it returns no keys, so ssh falls back to
// other methods instead of failing.
func (a *sshAgent) List() ([]*xagent.Key, error) {
	items, err := a.b.SSHKeys(a.r)
	if err != nil {
		return []*xagent.Key{}, nil
	}
	out := []*xagent.Key{}
	for _, it := range items {
		pk, err := ParsePublic(it.Fields["public"])
		if err != nil {
			continue
		}
		out = append(out, &xagent.Key{Format: pk.Type(), Blob: pk.Marshal(), Comment: it.Name})
	}
	return out, nil
}

func (a *sshAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags finds the ssh-key item whose public key is key, has the
// Backend authorise the use and reveal the private key, checks that it
// really is key's private half, signs and wipes it.
func (a *sshAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags xagent.SignatureFlags) (*ssh.Signature, error) {
	algo := ""
	if key.Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&xagent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&xagent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		default:
			return nil, ErrSHA1 // refused before any prompt or reveal
		}
	}
	fp := ssh.FingerprintSHA256(key)
	want := key.Marshal()

	items, err := a.b.SSHKeys(a.r)
	if err != nil {
		// Locked (or failing): let the backend refuse and audit the attempt.
		if _, secret, uerr := a.b.UseSSHKey(a.ctx, "", fp, a.r); uerr == nil {
			wipe(secret)
		}
		return nil, err
	}
	id := ""
	for _, it := range items {
		if pk, err := ParsePublic(it.Fields["public"]); err == nil && bytes.Equal(pk.Marshal(), want) {
			id = it.ID
			break
		}
	}
	if id == "" {
		return nil, ErrUnknownKey
	}

	_, secret, err := a.b.UseSSHKey(a.ctx, id, fp, a.r)
	if err != nil {
		return nil, err
	}
	k, err := parsePrivate(secret)
	wipe(secret)
	if err != nil {
		return nil, err
	}
	defer wipeKey(k)
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, ErrUnsupportedKey
	}
	// The item may have changed since the lookup, or hold a private key that
	// does not match its advertised public key: never sign with another key.
	if !bytes.Equal(signer.PublicKey().Marshal(), want) {
		return nil, ErrKeyMismatch
	}
	if algo != "" {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, ErrUnsupportedKey
		}
		return as.SignWithAlgorithm(rand.Reader, data, algo)
	}
	return signer.Sign(rand.Reader, data)
}

func (a *sshAgent) Add(xagent.AddedKey) error      { return ErrNotSupported }
func (a *sshAgent) Remove(ssh.PublicKey) error     { return ErrNotSupported }
func (a *sshAgent) RemoveAll() error               { return ErrNotSupported }
func (a *sshAgent) Lock([]byte) error              { return ErrNotSupported }
func (a *sshAgent) Unlock([]byte) error            { return ErrNotSupported }
func (a *sshAgent) Signers() ([]ssh.Signer, error) { return nil, ErrNotSupported }

// Extension: none supported (OpenSSH's session-bind@openssh.com is
// optional; this answer makes ssh carry on without it).
func (a *sshAgent) Extension(string, []byte) ([]byte, error) {
	return nil, xagent.ErrExtensionUnsupported
}

func wipe(b []byte) { secmem.Wipe(b) }
