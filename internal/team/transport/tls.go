// Package transport is the team network transport (spec §10.2–§10.3): a
// silent TCP listener that answers only after a valid knock, TLS 1.3 with
// a post-quantum hybrid key exchange and mutual Ed25519 key checks, a bind
// exchange that ties the TLS session to the knock, and length-prefixed
// frames.
//
// Order on every connection:
//
//  1. The client sends a 96-byte knock (package knock). The server reads it
//     under KnockDeadline and, on any failure, closes without writing a
//     byte.
//  2. TLS 1.3, X25519MLKEM768 only, ALPN "coffer/1", both sides presenting
//     self-issued Ed25519 certificates whose keys are checked by PeerCheck.
//  3. The client sends frame type 0 carrying knock.Bind(key, ekm,
//     ClientToServer), where ekm = ExportKeyingMaterial("coffer knock
//     bind", nonce, 32). The server checks it with hmac.Equal and closes
//     silently on a mismatch. Only then does the server send its own value
//     (ServerToClient), which the client checks the same way.
//
// What this protects, and under which assumptions: a party without a
// current knock key gets no byte from the server (HMAC-SHA-384 is a secure
// MAC and the key is secret). A party with the knock key but without a
// key PeerCheck accepts cannot complete the connection (Ed25519 and TLS
// 1.3 are secure; the key exchange stays confidential if either X25519 or
// ML-KEM-768 holds). The bind ties the authenticated session to a knock
// made with the knock key; it does not authenticate anyone by itself.
//
// Admission policy (who is a member) is the caller's: the transport only
// calls PeerCheck.
package transport

import (
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

const (
	// ALPN is the only application protocol offered and accepted.
	ALPN = "coffer/1"
	// bindLabel is the TLS exporter label of the knock bind (spec §10.2).
	bindLabel = "coffer knock bind"
)

var (
	// ErrPeer means the peer was reached but refused or was refused: its
	// key failed PeerCheck (or ours failed the peer's), the TLS parameters
	// did not match, or the bind exchange failed.
	ErrPeer = errors.New("transport: peer refused")
	// ErrNotCoffer means the server never sent a byte. The knock is
	// refused silently, so the client cannot tell why. A connection the
	// per-source rate limit drops is silent too (R42), so the text names it.
	ErrNotCoffer = errors.New("transport: the server did not answer (wrong address, wrong knock key, " +
		"the clock is off by more than 90 seconds: check the system time, " +
		"or too many connections from this address (rate limited): retry in a few seconds)")
)

// PeerCheck decides whether a peer's Ed25519 key is acceptable (a current
// member for the server, a node in the node set for a client). The key it
// receives is well formed and not a weak (small-order or non-canonical)
// point.
type PeerCheck func(pub ed25519.PublicKey) error

// baseConfig holds the settings shared by both sides: TLS 1.3 only, the
// hybrid post-quantum group only, ALPN coffer/1, no session resumption
// (a resumed session skips VerifyPeerCertificate, so a removed member
// holding a ticket would skip PeerCheck), and key's self-issued
// certificate.
func baseConfig(key crypto.Signer) *tls.Config {
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: true,
	}
	der, err := identity.SelfCertDER(key)
	if err != nil {
		// No error return in the API: the handshake fails instead.
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, err }
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, err }
		return cfg
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	return cfg
}

// verifyPeer checks the peer's certificate list: exactly one certificate,
// an Ed25519 key that is not weak, and check accepts it. A nil check
// refuses every peer. Nothing else about the certificate is examined.
func verifyPeer(raw [][]byte, check PeerCheck) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: %d certificates, want 1", ErrPeer, len(raw))
	}
	pub, err := identity.CertKey(raw[0])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPeer, err)
	}
	if !wire.ValidEd25519(pub) {
		return fmt.Errorf("%w: weak peer key", ErrPeer)
	}
	if check == nil {
		return fmt.Errorf("%w: no peer check", ErrPeer)
	}
	if err := check(pub); err != nil {
		return fmt.Errorf("%w: %v", ErrPeer, err)
	}
	return nil
}

// ErrConfig is returned by Dial and Listen for a TLS configuration without
// the settings of ClientTLS / ServerTLS.
var ErrConfig = errors.New("transport: TLS config not built by ClientTLS / ServerTLS")

// checkConfig refuses a configuration that lacks the settings ClientTLS
// (server false) or ServerTLS (server true) put in it. It is a cheap
// structural check against misuse (a hand-made or weakened config), not a
// proof of origin: a caller can still replace a callback.
func checkConfig(cfg *tls.Config, server bool) error {
	switch {
	case cfg == nil,
		cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13,
		len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768,
		len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != ALPN,
		!cfg.SessionTicketsDisabled, cfg.ClientSessionCache != nil,
		cfg.RootCAs != nil, cfg.ClientCAs != nil,
		cfg.VerifyConnection == nil,
		len(cfg.Certificates) != 1 && (cfg.GetCertificate == nil || cfg.GetClientCertificate == nil):
		return ErrConfig
	case server && (cfg.ClientAuth != tls.RequireAnyClientCert || cfg.VerifyPeerCertificate == nil):
		return ErrConfig
	case !server && (!cfg.InsecureSkipVerify || cfg.ServerName != ""):
		return ErrConfig
	}
	return nil
}

// verifyState checks the negotiated parameters: TLS 1.3, ALPN coffer/1, a
// full handshake (not a resumption) and exactly one peer certificate.
func verifyState(cs tls.ConnectionState) error {
	switch {
	case cs.Version != tls.VersionTLS13:
		return fmt.Errorf("%w: TLS version %x", ErrPeer, cs.Version)
	case cs.CurveID != tls.X25519MLKEM768:
		return fmt.Errorf("%w: key exchange %v", ErrPeer, cs.CurveID)
	case cs.NegotiatedProtocol != ALPN:
		return fmt.Errorf("%w: ALPN %q", ErrPeer, cs.NegotiatedProtocol)
	case cs.DidResume:
		return fmt.Errorf("%w: resumed session", ErrPeer)
	case len(cs.PeerCertificates) != 1:
		return fmt.Errorf("%w: %d peer certificates", ErrPeer, len(cs.PeerCertificates))
	}
	return nil
}

// ServerTLS returns the server configuration for node key nodeKey. Client
// certificates are required; their keys are checked with client (see
// PeerCheck), which is called once per handshake.
func ServerTLS(nodeKey ed25519.PrivateKey, client PeerCheck) *tls.Config {
	cfg := baseConfig(nodeKey)
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		return verifyPeer(raw, client)
	}
	cfg.VerifyConnection = verifyState
	return cfg
}

// ClientTLS returns the client configuration for identity key id. The
// server's key is checked with server.
//
// No certificate authority and no system roots are used, by design (spec
// §10.3): the only thing that makes a server trustworthy is that its key
// is in the team's verified node set, and a CA could only add a party able
// to vouch for other keys. So InsecureSkipVerify turns off the CA chain
// and name checks, and VerifyConnection checks the key itself on every
// connection (it runs on every handshake, resumed or not). No SNI is sent.
//
// id is an ed25519.PrivateKey or a crypto.Signer with an Ed25519 public key
// (the team client passes a key holder that a lock can wipe: a handshake
// under way then fails instead of signing with wiped memory).
func ClientTLS(id crypto.Signer, server PeerCheck) *tls.Config {
	cfg := baseConfig(id)
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyState(cs); err != nil {
			return err
		}
		return verifyPeer([][]byte{cs.PeerCertificates[0].Raw}, server)
	}
	return cfg
}

// peerKey returns the verified peer key of a completed handshake.
func peerKey(cs tls.ConnectionState) (ed25519.PublicKey, error) {
	if len(cs.PeerCertificates) != 1 {
		return nil, ErrPeer
	}
	return identity.CertKey(cs.PeerCertificates[0].Raw)
}
