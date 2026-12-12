package tpm2

// Salted HMAC and policy sessions with AES-128-CFB parameter encryption
// (TCG TPM 2.0 Library Part 1 §19.6 "HMAC authorizations", §21 "Session-
// based encryption", Annex C.6.1 "ECC secret sharing for sessions"; Part 3
// TPM2_StartAuthSession, TPM2_PolicyAuthValue).
//
// Why: a password session sends the authValue in clear, and Unseal returns
// the sealed data in clear, so anyone on the TPM bus (an LPC/SPI sniffer,
// or a hostile layer between coffer and the TPM) sees both. A salted
// session derives a session key the bus never carries (the salt is sent
// ECDH-encrypted to a TPM key), authorizes with an HMAC instead of the
// authValue, and encrypts the first parameter each way.
//
// Limits:
//   - The salt key's public area is trusted as the caller got it (from
//     CreatePrimary). An active interposer present at that moment could
//     substitute its own key; a passive sniffer learns nothing.
//   - Only the first session of a command encrypts parameters, so the
//     nonceDecrypt/nonceEncrypt terms of Part 1 §19.6.5 never arise.
//   - Sessions are unbound (bind = TPM_RH_NULL).

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// TPMA_SESSION bits (Part 2 §8.4).
const (
	attrContinueSession = 0x01
	attrDecrypt         = 0x20 // the first command parameter is encrypted
	attrEncrypt         = 0x40 // the first response parameter is encrypted
)

const (
	seHMAC   = 0x00 // TPM_SE_HMAC
	sePolicy = 0x01 // TPM_SE_POLICY

	nonceSize = sha256.Size
)

// HMACSession is a salted, unbound authorization session using SHA-256,
// with AES-128-CFB parameter encryption in both directions: an HMAC
// session, or a policy session when started with policy=true. It stays
// loaded (continueSession) until CloseSession. A session is not safe for
// concurrent use: use one per goroutine.
type HMACSession struct {
	handle Handle
	policy bool

	sessionKey  []byte
	nonceTPM    []byte
	nonceCaller []byte // of the command in progress
	attrs       byte   // of the command in progress

	// authValueNeeded: a policy session ran PolicyAuthValue, so its HMAC
	// key includes the authorized entity's authValue. The TPM clears this
	// state after each successful use, and so does the client.
	authValueNeeded bool

	// broken: a response failed verification; the session's nonces can
	// no longer be trusted and it refuses further use.
	broken error
}

// Handle is the session handle (0x02xxxxxx HMAC, 0x03xxxxxx policy).
func (s *HMACSession) Handle() Handle { return s.handle }

// StartSaltedSession starts a salted, unbound session. The salt is a
// fresh 32-byte value that the TPM recovers with saltKey's private key: an
// ephemeral P-256 ECDH key pair is generated, Z = x(ephemeral * Qs), salt =
// KDFe(SHA-256, Z, "SECRET", Qe.x, Qs.x, 256), and the ephemeral public
// point is sent as the encrypted salt. The session key is KDFa(SHA-256,
// salt, "ATH", nonceTPM, nonceCaller, 256) (Part 1 §19.6).
//
// saltKey must be a loaded ECC P-256 decryption key with a SHA-256 name
// (coffer's primary from CreatePrimaryECC), and saltPub its public area as
// returned when it was created or loaded by this client: the call refuses
// a public whose name is not the one recorded for saltKey.
func (t *TPM) StartSaltedSession(saltKey Handle, saltPub Public, policy bool) (*HMACSession, error) {
	t.mu.Lock()
	known := t.names[saltKey]
	t.mu.Unlock()
	if want := saltPub.Name(); known == nil || want == nil || string(known) != string(want) {
		return nil, fmt.Errorf("tpm2: salt key 0x%08X is not a key this client loaded with that public area", uint32(saltKey))
	}
	// Use the fields of the bytes the name was checked over, not fields a
	// caller may have edited.
	saltPub, err := ParsePublic(saltPub.raw)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt, encSalt, err := eccSalt(eph, saltPub)
	if err != nil {
		return nil, err
	}
	defer clear(salt)
	nonceCaller := make([]byte, nonceSize)
	if _, err := rand.Read(nonceCaller); err != nil {
		return nil, err
	}
	typ := uint8(seHMAC)
	if policy {
		typ = sePolicy
	}
	var p buf
	p.tpm2b(nonceCaller)
	p.tpm2b(encSalt)
	p.u8(typ)
	p.u16(AlgAES) // symmetric: TPMT_SYM_DEF AES-128-CFB
	p.u16(128)
	p.u16(AlgCFB)
	p.u16(AlgSHA256) // authHash
	hs, rp, err := t.run(cmdSpec{
		cc: ccStartAuthSession, handles: []Handle{saltKey, RHNull}, params: p, nOutH: 1,
	})
	if err != nil {
		return nil, err
	}
	r := reader{p: rp}
	nonceTPM := r.tpm2b(maxDigest)
	if err := r.end(); err != nil {
		t.flushQuiet(hs[0])
		return nil, fmt.Errorf("tpm2: StartAuthSession response: %w", err)
	}
	wantType := Handle(0x02) // TPM_HT_HMAC_SESSION
	if policy {
		wantType = 0x03 // TPM_HT_POLICY_SESSION
	}
	if hs[0]>>24 != wantType {
		t.flushQuiet(hs[0])
		return nil, fmt.Errorf("tpm2: StartAuthSession returned handle 0x%08X", uint32(hs[0]))
	}
	if len(nonceTPM) < 16 {
		t.flushQuiet(hs[0])
		return nil, fmt.Errorf("tpm2: StartAuthSession nonceTPM of %d bytes", len(nonceTPM))
	}
	return &HMACSession{
		handle:     hs[0],
		policy:     policy,
		sessionKey: KDFa(crypto.SHA256, salt, "ATH", nonceTPM, nonceCaller, 8*sha256.Size),
		nonceTPM:   append([]byte(nil), nonceTPM...),
	}, nil
}

// eccSalt computes the session salt and its TPMS_ECC_POINT encoding for
// salt key pub, from the ephemeral key eph (Part 1 Annex C.6.1; the TPM
// side is CryptSecretDecrypt with label "SECRET").
func eccSalt(eph *ecdh.PrivateKey, pub Public) (salt, encSalt []byte, err error) {
	if pub.Type != AlgECC || pub.CurveID != ECCNistP256 {
		return nil, nil, errors.New("tpm2: salt key must be an ECC NIST P-256 key")
	}
	if pub.NameAlg != AlgSHA256 {
		return nil, nil, errors.New("tpm2: salt key must have a SHA-256 name algorithm")
	}
	if pub.Attributes&objDecrypt == 0 {
		return nil, nil, errors.New("tpm2: salt key is not a decryption key")
	}
	if eph.Curve() != ecdh.P256() {
		return nil, nil, errors.New("tpm2: ephemeral key is not P-256")
	}
	if len(pub.X) > 32 || len(pub.Y) > 32 {
		return nil, nil, errors.New("tpm2: salt key point coordinates too long")
	}
	pt := make([]byte, 65)
	pt[0] = 4
	copy(pt[1+32-len(pub.X):33], pub.X)
	copy(pt[33+32-len(pub.Y):], pub.Y)
	qs, err := ecdh.P256().NewPublicKey(pt) // rejects points off the curve
	if err != nil {
		return nil, nil, fmt.Errorf("tpm2: salt key point: %w", err)
	}
	z, err := eph.ECDH(qs)
	if err != nil {
		return nil, nil, err
	}
	defer clear(z)
	qe := eph.PublicKey().Bytes() // 0x04 || X || Y
	// partyVInfo is Qs.x exactly as the TPM holds it in its public area.
	salt = KDFe(crypto.SHA256, z, "SECRET", qe[1:33], pub.X, 8*sha256.Size)
	var b buf
	b.tpm2b(qe[1:33])
	b.tpm2b(qe[33:])
	return salt, b, nil
}

// PolicyAuthValue runs TPM2_PolicyAuthValue on a policy session: the
// policy then requires the authorized entity's authValue, which the next
// command proves with an HMAC keyed by sessionKey || authValue (never the
// authValue itself on the bus). The TPM resets the policy after each
// successful command, so run it again before each use. After a failed
// command, close the policy session and start a new one.
func (t *TPM) PolicyAuthValue(s *HMACSession) error {
	if s == nil || !s.policy {
		return errors.New("tpm2: PolicyAuthValue needs a policy session")
	}
	if s.broken != nil {
		return s.broken
	}
	if s.handle == 0 {
		return errors.New("tpm2: session is closed")
	}
	if _, _, err := t.run(cmdSpec{cc: ccPolicyAuthValue, handles: []Handle{s.handle}}); err != nil {
		return err
	}
	s.authValueNeeded = true
	return nil
}

// policyAuthValueDigest is the policy digest of a policy consisting of
// TPM2_PolicyAuthValue alone: SHA-256(0^32 || TPM_CC_PolicyAuthValue)
// (Part 3 TPM2_PolicyAuthValue: policyDigest_new = H(policyDigest_old || commandCode)).
func policyAuthValueDigest() []byte {
	h := sha256.New()
	h.Write(make([]byte, sha256.Size))
	h.Write(binary.BigEndian.AppendUint32(nil, ccPolicyAuthValue))
	return h.Sum(nil)
}

// CloseSession flushes the session from the TPM and forgets its key.
func (t *TPM) CloseSession(s *HMACSession) error {
	if s == nil || s.handle == 0 {
		return nil
	}
	err := t.FlushContext(s.handle)
	s.handle = 0
	clear(s.sessionKey)
	s.sessionKey = nil
	return err
}

// WithAuth returns a Session that authorizes one handle in one command
// with this session, proving objAuth (the authValue of the entity at that
// handle: the object, NV index or hierarchy) without sending it. Trailing
// zero octets of objAuth are dropped, as the TPM does (Part 1 §19.6.5,
// note 2). Its copy of objAuth is wiped when the command is done; call
// WithAuth again for the next command.
func (s *HMACSession) WithAuth(objAuth []byte) Session {
	a := objAuth
	for len(a) > 0 && a[len(a)-1] == 0 {
		a = a[:len(a)-1]
	}
	return &authSession{s: s, auth: append([]byte(nil), a...)}
}

type authSession struct {
	s    *HMACSession
	auth []byte
	used bool
}

func (a *authSession) wipe() {
	clear(a.auth)
	a.auth, a.used = nil, true
}

func (a *authSession) needsNames() bool { return true }

func (a *authSession) begin(allowCmd, allowRsp bool) (bool, bool, error) {
	s := a.s
	if a.used {
		return false, false, errUsed
	}
	if s.broken != nil {
		return false, false, s.broken
	}
	if s.handle == 0 || s.sessionKey == nil {
		return false, false, errors.New("tpm2: session is closed")
	}
	if len(a.auth) > maxDigest {
		return false, false, fmt.Errorf("tpm2: authValue of %d bytes over the %d-byte limit", len(a.auth), maxDigest)
	}
	n := make([]byte, nonceSize)
	if _, err := rand.Read(n); err != nil {
		return false, false, err
	}
	s.nonceCaller = n
	s.attrs = attrContinueSession
	if allowCmd {
		s.attrs |= attrDecrypt
	}
	if allowRsp {
		s.attrs |= attrEncrypt
	}
	return allowCmd, allowRsp, nil
}

// hmacKey is sessionKey || authValue, except for a policy session that did
// not run PolicyAuthValue, whose key is sessionKey alone (Part 1 §19.6).
func (a *authSession) hmacKey() []byte {
	k := make([]byte, 0, len(a.s.sessionKey)+len(a.auth)) // no reallocation copy
	k = append(k, a.s.sessionKey...)
	if !a.s.policy || a.s.authValueNeeded {
		k = append(k, a.auth...)
	}
	return k
}

// cfb applies AES-128-CFB to p in place with key || IV = KDFa(SHA-256,
// sessionKey || authValue, "CFB", nonceNewer, nonceOlder, 256) (Part 1
// §21). The authValue is included whenever the session authorizes a
// handle, which every authSession does (TCG reference implementation,
// ParseSessionBuffer: "no matter if the handle is the session bound
// entity or not").
func (a *authSession) cfb(p, newer, older []byte, enc bool) error {
	value := make([]byte, 0, len(a.s.sessionKey)+len(a.auth)) // no reallocation copy
	value = append(append(value, a.s.sessionKey...), a.auth...)
	kiv := KDFa(crypto.SHA256, value, "CFB", newer, older, 256)
	clear(value)
	defer clear(kiv)
	blk, err := aes.NewCipher(kiv[:16])
	if err != nil {
		return err
	}
	if enc {
		cipher.NewCFBEncrypter(blk, kiv[16:]).XORKeyStream(p, p)
	} else {
		cipher.NewCFBDecrypter(blk, kiv[16:]).XORKeyStream(p, p)
	}
	return nil
}

func (a *authSession) abandon(err error) {
	if a.s.broken == nil {
		a.s.broken = fmt.Errorf("tpm2: session state unknown after a failed exchange (%v); start a new session", err)
	}
}

func (a *authSession) encrypt(p []byte) error {
	return a.cfb(p, a.s.nonceCaller, a.s.nonceTPM, true)
}

func (a *authSession) decrypt(p []byte) error {
	return a.cfb(p, a.s.nonceTPM, a.s.nonceCaller, false)
}

func (a *authSession) authCommand(cc uint32, names [][]byte, params []byte) ([]byte, error) {
	s := a.s
	if a.used {
		return nil, errUsed
	}
	// cpHash = SHA-256(commandCode || name(handle 1) || ... || parameters),
	// over the parameters as sent (encrypted).
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint32(nil, cc))
	for i, n := range names {
		if n == nil {
			return nil, fmt.Errorf("tpm2: name of handle %d unknown; cannot authorize with an HMAC", i+1)
		}
		h.Write(n)
	}
	h.Write(params)
	key := a.hmacKey()
	defer clear(key)
	m := hmac.New(sha256.New, key)
	m.Write(h.Sum(nil))
	m.Write(s.nonceCaller) // nonceNewer
	m.Write(s.nonceTPM)    // nonceOlder
	m.Write([]byte{s.attrs})
	var b buf
	b.u32(uint32(s.handle))
	b.tpm2b(s.nonceCaller)
	b.u8(s.attrs)
	b.tpm2b(m.Sum(nil))
	return b, nil
}

func (a *authSession) authResponse(cc uint32, params, area []byte) error {
	s := a.s
	r := reader{p: area}
	nonce := r.tpm2b(maxDigest)
	attrs := r.u8()
	got := r.tpm2b(maxDigest)
	if err := r.end(); err != nil {
		s.broken = fmt.Errorf("tpm2: session unusable after a malformed response: %w", err)
		return s.broken
	}
	if len(nonce) < 16 {
		s.broken = errors.New("tpm2: session unusable: response nonceTPM too short")
		return s.broken
	}
	// rpHash = SHA-256(responseCode (0) || commandCode || parameters).
	h := sha256.New()
	h.Write([]byte{0, 0, 0, 0})
	h.Write(binary.BigEndian.AppendUint32(nil, cc))
	h.Write(params)
	key := a.hmacKey()
	defer clear(key)
	m := hmac.New(sha256.New, key)
	m.Write(h.Sum(nil))
	m.Write(nonce)         // nonceNewer: the new nonceTPM
	m.Write(s.nonceCaller) // nonceOlder
	m.Write([]byte{attrs})
	if !hmac.Equal(m.Sum(nil), got) {
		s.broken = errors.New("tpm2: response HMAC does not verify; session unusable")
		return s.broken
	}
	s.nonceTPM = append([]byte(nil), nonce...)
	if s.policy {
		s.authValueNeeded = false // the TPM reset the policy
	}
	if attrs&attrContinueSession == 0 {
		s.handle = 0 // the TPM flushed it
	}
	return nil
}
