// Package sshagent serves the SSH agent protocol from vault ssh-key items.
// It holds no keys: every List asks the Backend for the current ssh-key
// items, and every signature goes through Backend.UseSSHKey (policy gate,
// presence, audit), which lends the private key to a signing callback and
// wipes it.
package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/policy"
	"coffer/internal/vault"
)

// Backend is what the agent daemon (agent.Server) provides.
type Backend interface {
	// SSHKeys returns the metadata (no secrets) of all ssh-key items. While
	// the vault is locked the error matches ErrLocked.
	SSHKeys(r policy.Requester) ([]vault.Item, error)
	// UseSSHKey authorises requester r to sign with item id (policy gate,
	// presence prompt), then calls sign with the revealed private key and
	// wipes it. A keyed ssh-sign event recording fingerprint is written only
	// if sign succeeds; otherwise a denied event with sign's decision. sign
	// runs at most once and must not keep secret. Returns sign's error, or
	// the refusal.
	UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester, sign func(secret []byte) (decision string, err error)) error
	// SSHRefused records a refused request that involves no item use
	// (reasons: RefusedLocked, RefusedUnknownKey, RefusedSHA1). The backend
	// may rate-limit these.
	SSHRefused(r policy.Requester, fingerprint, reason string)
}

// Refusal reasons passed to Backend.SSHRefused, and decisions recorded for
// a failed signing step.
const (
	RefusedLocked     = "locked"
	RefusedUnknownKey = "unknown-key"
	RefusedSHA1       = "sha1-refused"
	DecisionMismatch  = "key-mismatch"
	DecisionBadKey    = "bad-key"
	DecisionSignError = "sign-failed"
)

var (
	// ErrLocked: the vault is locked (Backend.SSHKeys).
	ErrLocked = errors.New("coffer ssh agent: vault is locked")
	// ErrNotSupported is returned for key management requests: keys are
	// added and removed with coffer itself.
	ErrNotSupported = errors.New("coffer ssh agent: not supported, use coffer")
	// ErrSHA1 is returned for an RSA signature request without the
	// rsa-sha2-256 or rsa-sha2-512 flag (that would be ssh-rsa, SHA-1).
	ErrSHA1 = errors.New("coffer ssh agent: ssh-rsa (SHA-1) signatures are refused; use rsa-sha2-256/512")
	// ErrUnknownKey: the requested key is not an ssh-key item in the vault.
	ErrUnknownKey = errors.New("coffer ssh agent: key not found")
	// ErrKeyMismatch: the item's private key is not the requested public key.
	ErrKeyMismatch = errors.New("coffer ssh agent: stored private key does not match the requested public key")
)

type sshAgent struct {
	ctx context.Context
	b   Backend
	r   policy.Requester
}

// New returns an agent for one client connection. r is the connecting
// process as identified by the OS; ctx bounds presence prompts (cancel it
// when the connection goes away).
func New(ctx context.Context, b Backend, r policy.Requester) xagent.ExtendedAgent {
	return &sshAgent{ctx: ctx, b: b, r: r}
}

// List returns the public keys of the vault's ssh-key items (comment: item
// name). While the vault is locked it returns no keys, so ssh falls back to
// other methods instead of failing; other errors are returned.
func (a *sshAgent) List() ([]*xagent.Key, error) {
	items, err := a.b.SSHKeys(a.r)
	if errors.Is(err, ErrLocked) {
		return []*xagent.Key{}, nil
	}
	if err != nil {
		return nil, err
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

// SignWithFlags signs with the ssh-key item whose public key is key. Every
// item advertising key is tried in vault order: one whose private key does
// not match (or does not parse) is skipped (and audited as such), so a
// duplicate advertisement cannot block the genuine key.
func (a *sshAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags xagent.SignatureFlags) (*ssh.Signature, error) {
	fp := ssh.FingerprintSHA256(key)
	algo := ""
	if key.Type() == ssh.KeyAlgoRSA {
		switch {
		case flags&xagent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&xagent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		default:
			a.b.SSHRefused(a.r, fp, RefusedSHA1) // refused before any prompt or reveal
			return nil, ErrSHA1
		}
	}
	want := key.Marshal()

	items, err := a.b.SSHKeys(a.r)
	if err != nil {
		if errors.Is(err, ErrLocked) {
			a.b.SSHRefused(a.r, fp, RefusedLocked)
		}
		return nil, err
	}
	var ids []string
	for _, it := range items {
		if pk, err := ParsePublic(it.Fields["public"]); err == nil && bytes.Equal(pk.Marshal(), want) {
			ids = append(ids, it.ID)
		}
	}
	if len(ids) == 0 {
		a.b.SSHRefused(a.r, fp, RefusedUnknownKey)
		return nil, ErrUnknownKey
	}

	var lastErr error
	for _, id := range ids {
		var sig *ssh.Signature
		err := a.b.UseSSHKey(a.ctx, id, fp, a.r, func(secret []byte) (string, error) {
			s, dec, err := signWith(secret, want, algo, data)
			sig = s
			return dec, err
		})
		if err == nil {
			return sig, nil
		}
		if !errors.Is(err, ErrKeyMismatch) && !errors.Is(err, ErrBadKey) && !errors.Is(err, ErrUnsupportedKey) {
			return nil, err // denied, locked, ...: stop, do not prompt again
		}
		lastErr = err
	}
	return nil, lastErr
}

// signWith parses secret, checks it is the private half of want, signs and
// wipes the parsed key.
func signWith(secret, want []byte, algo string, data []byte) (*ssh.Signature, string, error) {
	k, err := parsePrivate(secret)
	if err != nil {
		return nil, DecisionBadKey, err
	}
	defer wipeKey(k)
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, DecisionBadKey, ErrUnsupportedKey
	}
	// Never sign with another key than the one asked for (the item may hold
	// a private key that does not match its advertised public key).
	if !bytes.Equal(signer.PublicKey().Marshal(), want) {
		return nil, DecisionMismatch, ErrKeyMismatch
	}
	var sig *ssh.Signature
	if algo != "" {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, DecisionBadKey, ErrUnsupportedKey
		}
		sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, DecisionSignError, err
	}
	return sig, "", nil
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
