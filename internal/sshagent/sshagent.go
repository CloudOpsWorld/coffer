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
	"sync"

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
	// the refusal. b is the connection's session binding: only a Graceable
	// one may use or record a grace grant (P5), and the prompt and the
	// audit entry name its destination.
	UseSSHKey(ctx context.Context, id, fingerprint string, r policy.Requester, b Binding, sign func(secret []byte) (decision string, err error)) error
	// SSHRefused records a refused request that involves no item use
	// (reasons: RefusedLocked, RefusedUnknownKey, RefusedSHA1,
	// RefusedBadBind, RefusedItemLocked). The backend may rate-limit these.
	// itemID is the item the request matched ("" when none did).
	SSHRefused(r policy.Requester, itemID, fingerprint, reason string)
	// AppUnlockReady reports whether a one-use unlock can be asked for now
	// (the verified desktop app is attached; desktop spec §10). Keys of
	// items with app-unlock are offered and passed to UseSSHKey only then.
	AppUnlockReady() bool
}

// appUnlockable reports whether it is an ssh-key item whose only obstacle
// is its locked private key and which allows a one-use unlock through the
// app: the agent holds such a request until the app answers.
func appUnlockable(it vault.Item) bool {
	if !it.AppUnlock {
		return false
	}
	_, why := vault.SSHUsable(it)
	return why == "private key is locked"
}

// Binding summarises the session-bind@openssh.com requests one agent
// connection made (OpenSSH PROTOCOL.agent, "session-bind"; P5).
//
// OpenSSH 8.9+ binds each agent connection to the SSH session it serves:
// the client sends the server's host key, the session identifier and the
// server's signature over it, and whether the connection is forwarded
// (ssh -A). A forwarded connection carries the forwarding hop's bind and
// then the remote client's own binds.
type Binding struct {
	Bound     bool   // at least one valid session-bind
	Forwarded bool   // some bind had is_forwarding set
	HostKey   string // SHA256 fingerprint of the newest bind's host key ("" if unbound)
}

// Graceable reports whether a grace window may apply to signatures on
// this connection: only one with at least one valid bind, none of them
// forwarded (fail closed: an unbound connection may be a forwarded one
// from an older client). The grace grant is keyed on HostKey as well
// (V-AB-01): with a local ssh older than 8.9 the far end of a forwarded
// connection can bind it itself as not forwarded, so a bind only ever
// earns grace for its own host key.
func (b Binding) Graceable() bool { return b.Bound && !b.Forwarded }

// Refusal reasons passed to Backend.SSHRefused, and decisions recorded for
// a failed signing step.
const (
	RefusedLocked     = "locked"
	RefusedUnknownKey = "unknown-key"
	RefusedSHA1       = "sha1-refused"
	RefusedBadBind    = "bad-session-bind"
	RefusedItemLocked = "item-locked" // the key's item has its private key locked (item lock)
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
	// ErrItemLocked: the key's private key is locked with an item lock,
	// which SSH cannot ask for; unlock it with `coffer get` instead.
	ErrItemLocked = errors.New("coffer ssh agent: the private key is locked with an item lock; ssh cannot use it")
	// ErrKeyMismatch: the item's private key is not the requested public key.
	ErrKeyMismatch = errors.New("coffer ssh agent: stored private key does not match the requested public key")
	// ErrBadBind: a session-bind on this connection was malformed or its
	// host-key signature did not verify; the connection signs nothing.
	ErrBadBind = errors.New("coffer ssh agent: invalid session-bind on this connection; refusing to sign")
)

// SessionBindExtension is OpenSSH's session-binding extension name.
const SessionBindExtension = "session-bind@openssh.com"

// Bounds on session binds (as OpenSSH's ssh-agent: at most 16 per
// connection; a session identifier is an exchange hash, at most SHA-512).
const (
	maxBinds        = 16
	maxSessionIDLen = 64
)

type bind struct {
	hostKey   []byte // wire form
	sessionID []byte
	forwarded bool
	fp        string
}

type sshAgent struct {
	ctx context.Context
	b   Backend
	r   policy.Requester

	mu      sync.Mutex
	binds   []bind
	invalid bool // a bind failed: refuse every later signature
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
	appReady := false
	for _, it := range items {
		if appUnlockable(it) && !appReady {
			appReady = a.b.AppUnlockReady()
		}
		if ok, _ := vault.SSHUsable(it); !ok && !(appReady && appUnlockable(it)) {
			continue // e.g. a locked private key: not offered (unless the app can unlock it once)
		}
		pk, err := ParsePublic(it.Plain(vault.FieldPublicKey))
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
			a.b.SSHRefused(a.r, "", fp, RefusedSHA1) // refused before any prompt or reveal
			return nil, ErrSHA1
		}
	}
	want := key.Marshal()
	b, ok := a.binding()
	if !ok {
		a.b.SSHRefused(a.r, "", fp, RefusedBadBind)
		return nil, ErrBadBind
	}

	items, err := a.b.SSHKeys(a.r)
	if err != nil {
		if errors.Is(err, ErrLocked) {
			a.b.SSHRefused(a.r, "", fp, RefusedLocked)
		}
		return nil, err
	}
	var ids []string
	lockedID := ""
	for _, it := range items {
		pk, err := ParsePublic(it.Plain(vault.FieldPublicKey))
		if err != nil || !bytes.Equal(pk.Marshal(), want) {
			continue
		}
		if ok, _ := vault.SSHUsable(it); ok || appUnlockable(it) && a.b.AppUnlockReady() {
			ids = append(ids, it.ID) // an app-unlock item: the agent holds it for the app
		} else if f, has := it.Field(vault.FieldPrivateKey); has && f.Level == vault.LevelLocked && lockedID == "" {
			lockedID = it.ID
		}
	}
	if len(ids) == 0 && lockedID != "" {
		// Decidable without secrets: refused before any prompt, on record.
		a.b.SSHRefused(a.r, lockedID, fp, RefusedItemLocked)
		return nil, ErrItemLocked
	}
	if len(ids) == 0 {
		a.b.SSHRefused(a.r, "", fp, RefusedUnknownKey)
		return nil, ErrUnknownKey
	}

	var lastErr error
	for _, id := range ids {
		var sig *ssh.Signature
		err := a.b.UseSSHKey(a.ctx, id, fp, a.r, b, func(secret []byte) (string, error) {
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

// binding summarises the connection's binds; ok is false once a bind
// failed (the connection then signs nothing).
func (a *sshAgent) binding() (Binding, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.invalid {
		return Binding{}, false
	}
	var b Binding
	for _, bd := range a.binds {
		b.Bound = true
		b.Forwarded = b.Forwarded || bd.forwarded
		b.HostKey = bd.fp
	}
	return b, true
}

// Extension handles session-bind@openssh.com; every other extension is
// unsupported (SSH_AGENT_FAILURE).
func (a *sshAgent) Extension(typ string, contents []byte) ([]byte, error) {
	if typ != SessionBindExtension {
		return nil, xagent.ErrExtensionUnsupported
	}
	if err := a.sessionBind(contents); err != nil {
		return nil, err // SSH_AGENT_EXTENSION_FAILURE
	}
	return nil, nil // SSH_AGENT_SUCCESS
}

// sessionBind parses and verifies one session-bind request (PROTOCOL.agent:
// string hostkey, string session identifier, string signature, bool
// is_forwarding) and records it. The signature must verify under the host
// key over the session identifier. Any failure, a repeated session
// identifier bound to another host key, a new bind after a
// non-forwarding (authentication) bind, or more than maxBinds binds marks
// the connection invalid: it then refuses every signature (fail closed).
func (a *sshAgent) sessionBind(contents []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	bd, err := parseBind(contents)
	if err == nil {
		for _, old := range a.binds {
			if bytes.Equal(old.sessionID, bd.sessionID) {
				if bytes.Equal(old.hostKey, bd.hostKey) && old.forwarded == bd.forwarded {
					return nil // already recorded
				}
				err = errors.New("session identifier bound to another host key")
			}
		}
	}
	if err == nil && len(a.binds) > 0 && !a.binds[len(a.binds)-1].forwarded {
		err = errors.New("connection already bound for authentication")
	}
	if err == nil && len(a.binds) >= maxBinds {
		err = errors.New("too many session binds")
	}
	if err != nil {
		a.invalid = true
		return err
	}
	a.binds = append(a.binds, bd)
	return nil
}

func parseBind(contents []byte) (bind, error) {
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return bind{}, errors.New("malformed session-bind")
	}
	if len(msg.SessionID) == 0 || len(msg.SessionID) > maxSessionIDLen {
		return bind{}, errors.New("bad session identifier length")
	}
	hk, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return bind{}, errors.New("bad host key")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return bind{}, errors.New("malformed host key signature")
	}
	if err := hk.Verify(msg.SessionID, &sig); err != nil {
		return bind{}, errors.New("host key signature does not verify")
	}
	return bind{hostKey: bytes.Clone(msg.HostKey), sessionID: bytes.Clone(msg.SessionID),
		forwarded: msg.Forwarding, fp: ssh.FingerprintSHA256(hk)}, nil
}
