package tpm2

// Unit tests for salted HMAC / policy sessions against a fake TPM.
//
// sessionTPM below plays the TPM side of TCG TPM 2.0 Part 1 §19.6 (session
// key, HMAC) and §21 (AES-CFB parameter encryption). It is written in this
// file from the spec text, using only the standard library for HMAC and
// CFB, and does not call the client's session code; KDFa/KDFe are the
// production functions, which TestKDFaVector/TestKDFeVector check against
// reference-implementation vectors. It is not a substitute for swtpm (both
// sides share this author's reading of the spec), but it pins nonce order,
// key composition, attribute bits and the encrypt/HMAC/decrypt order.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

const (
	fakeSRK  Handle = 0x80000001
	fakeObj  Handle = 0x80000002
	fakeSess        = 0x02000000
	fakePol         = 0x03000000
)

type sessionTPM struct {
	t      *testing.T
	priv   *ecdh.PrivateKey
	srkPub Public

	sessKey    []byte
	nonceTPM   []byte
	policy     bool
	authNeeded bool

	names map[uint32][]byte
	auths map[uint32][]byte // entity authValues

	// handler runs an authorized command on its (decrypted) parameters.
	handler   func(cc uint32, handles []uint32, params []byte) ([]byte, uint32)
	nHandles  map[uint32]int
	lastAttrs byte
	tamper    bool // corrupt the next response HMAC
	garble    bool // corrupt the next response's size field
	cmds      [][]byte
	rsps      [][]byte
}

func trimZeros(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}

func newSessionTPM(t *testing.T) (*sessionTPM, *TPM) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := eccPublic(t, priv.PublicKey().Bytes())
	objName := append([]byte{0, 0x0B}, bytes.Repeat([]byte{0xAB}, 32)...)
	f := &sessionTPM{
		t: t, priv: priv, srkPub: pub,
		names: map[uint32][]byte{
			uint32(fakeSRK): pub.Name(), uint32(fakeObj): objName,
			uint32(RHOwner): {0x40, 0, 0, 1},
		},
		auths: map[uint32][]byte{},
		nHandles: map[uint32]int{
			ccStartAuthSession: 2, ccPolicyAuthValue: 1, ccUnseal: 1, ccCreate: 1,
			ccNVUndefineSpace: 2, ccNVReadPublic: 1, ccNVRead: 2,
		},
	}
	tp := New(f)
	tp.setName(fakeSRK, pub.Name())
	tp.setName(fakeObj, objName)
	return f, tp
}

// eccPublic is an SRK-like restricted P-256 decryption key public area for
// the uncompressed point pt.
func eccPublic(t *testing.T, pt []byte) Public {
	t.Helper()
	var tmpl buf
	tmpl.u16(AlgECC)
	tmpl.u16(AlgSHA256)
	tmpl.u32(objFixedTPM | objFixedParent | objSensitiveDataOrigin | objUserWithAuth | objNoDA | objRestricted | objDecrypt)
	tmpl.u16(0)
	tmpl.u16(AlgAES)
	tmpl.u16(128)
	tmpl.u16(AlgCFB)
	tmpl.u16(AlgNull)
	tmpl.u16(ECCNistP256)
	tmpl.u16(AlgNull)
	tmpl.tpm2b(pt[1:33])
	tmpl.tpm2b(pt[33:])
	pub, err := ParsePublic(tmpl)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (f *sessionTPM) Close() error { return nil }

// cfb applies AES-128-CFB with key||iv = KDFa(SHA-256, value, "CFB",
// newer, older, 256) to p in place.
func cfb(value, newer, older, p []byte, encrypt bool) {
	kiv := KDFa(crypto.SHA256, value, "CFB", newer, older, 256)
	blk, err := aes.NewCipher(kiv[:16])
	if err != nil {
		panic(err)
	}
	if encrypt {
		cipher.NewCFBEncrypter(blk, kiv[16:]).XORKeyStream(p, p)
	} else {
		cipher.NewCFBDecrypter(blk, kiv[16:]).XORKeyStream(p, p)
	}
}

func mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (f *sessionTPM) Send(cmd []byte) ([]byte, error) {
	f.cmds = append(f.cmds, append([]byte(nil), cmd...))
	rsp := f.serve(cmd)
	if f.garble {
		f.garble = false
		rsp = append([]byte(nil), rsp...)
		rsp[5]++
	}
	f.rsps = append(f.rsps, append([]byte(nil), rsp...))
	return rsp, nil
}

func (f *sessionTPM) serve(cmd []byte) []byte {
	r := reader{p: cmd}
	tag, size, cc := r.u16(), r.u32(), r.u32()
	if r.err != nil || int(size) != len(cmd) {
		f.t.Errorf("bad command header %x", cmd)
		return rcOnly(0x101)
	}
	var hs []uint32
	for i := 0; i < f.nHandles[cc]; i++ {
		hs = append(hs, r.u32())
	}
	switch cc {
	case ccStartAuthSession:
		return f.startAuthSession(tag, hs, r.p)
	case ccPolicyAuthValue:
		if tag != stNoSessions || len(r.p) != 0 || hs[0] != fakePol || !f.policy {
			f.t.Errorf("PolicyAuthValue: tag %x handles %x params %x", tag, hs, r.p)
			return rcOnly(0x101)
		}
		f.authNeeded = true
		return okResp(false, nil, nil)
	case ccNVReadPublic:
		return f.handlerResp(cc, hs, r.p)
	}
	if tag != stSessions {
		f.t.Errorf("cc 0x%X without sessions", cc)
		return rcOnly(0x101)
	}
	areaLen := r.u32()
	area := r.take(int(areaLen))
	params := append([]byte(nil), r.p...)
	ar := reader{p: area}
	sh := ar.u32()
	nonceCaller := append([]byte(nil), ar.tpm2b(64)...)
	attrs := ar.u8()
	gotHMAC := ar.tpm2b(64)
	if ar.end() != nil || r.err != nil {
		f.t.Errorf("bad auth area %x", area)
		return rcOnly(0x101)
	}
	f.lastAttrs = attrs
	if (f.policy && sh != fakePol) || (!f.policy && sh != fakeSess) || len(nonceCaller) != 32 {
		f.t.Errorf("session handle 0x%X nonce %d bytes", sh, len(nonceCaller))
		return rcOnly(0x101)
	}
	auth := trimZeros(f.auths[hs[0]])
	hkey := append([]byte(nil), f.sessKey...)
	if !f.policy || f.authNeeded {
		hkey = append(hkey, auth...)
	}
	cp := sha256.New()
	cp.Write(binary.BigEndian.AppendUint32(nil, cc))
	for _, h := range hs {
		n := f.names[h]
		if n == nil {
			f.t.Errorf("no name for 0x%X", h)
		}
		cp.Write(n)
	}
	cp.Write(params) // on-wire (encrypted) parameters
	want := mac(hkey, cp.Sum(nil), nonceCaller, f.nonceTPM, []byte{attrs})
	if !hmac.Equal(want, gotHMAC) {
		return rcOnly(0x98E) // TPM_RC_AUTH_FAIL, session 1
	}
	encValue := append(append([]byte(nil), f.sessKey...), auth...)
	if attrs&0x20 != 0 { // decrypt: first command parameter is encrypted
		n := int(binary.BigEndian.Uint16(params))
		cfb(encValue, nonceCaller, f.nonceTPM, params[2:2+n], false)
	}
	out, rc := f.handler(cc, hs, params)
	if rc != 0 {
		return rcOnly(rc) // nonceTPM unchanged
	}
	newNonce := make([]byte, 32)
	_, _ = rand.Read(newNonce)
	if attrs&0x40 != 0 { // encrypt: first response parameter
		n := int(binary.BigEndian.Uint16(out))
		cfb(encValue, newNonce, nonceCaller, out[2:2+n], true)
	}
	rattrs := attrs
	rp := sha256.New()
	rp.Write([]byte{0, 0, 0, 0})
	rp.Write(binary.BigEndian.AppendUint32(nil, cc))
	rp.Write(out)
	rmac := mac(hkey, rp.Sum(nil), newNonce, nonceCaller, []byte{rattrs})
	if f.tamper {
		rmac[0] ^= 1
		f.tamper = false
	}
	f.nonceTPM = newNonce
	if f.policy {
		f.authNeeded = false // policy reset after a successful use
	}
	var b buf
	b.u16(stSessions)
	b.u32(0)
	b.u32(0)
	b.u32(uint32(len(out)))
	b = append(b, out...)
	b.tpm2b(newNonce)
	b.u8(rattrs)
	b.tpm2b(rmac)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return b
}

func (f *sessionTPM) handlerResp(cc uint32, hs []uint32, params []byte) []byte {
	out, rc := f.handler(cc, hs, params)
	if rc != 0 {
		return rcOnly(rc)
	}
	return okResp(false, nil, out)
}

func (f *sessionTPM) startAuthSession(tag uint16, hs []uint32, p []byte) []byte {
	if tag != stNoSessions || hs[0] != uint32(fakeSRK) || hs[1] != uint32(RHNull) {
		f.t.Errorf("StartAuthSession tag %x handles %x", tag, hs)
		return rcOnly(0x101)
	}
	r := reader{p: p}
	nonceCaller := append([]byte(nil), r.tpm2b(64)...)
	encSalt := r.tpm2b(256)
	typ := r.u8()
	symAlg, symBits, symMode, authHash := r.u16(), r.u16(), r.u16(), r.u16()
	if r.end() != nil || len(nonceCaller) != 32 || symAlg != AlgAES || symBits != 128 || symMode != AlgCFB || authHash != AlgSHA256 {
		f.t.Errorf("StartAuthSession params %x", p)
		return rcOnly(0x101)
	}
	er := reader{p: encSalt}
	x, y := er.tpm2b(32), er.tpm2b(32)
	if er.end() != nil {
		f.t.Errorf("encrypted salt %x", encSalt)
		return rcOnly(0x101)
	}
	qe, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		f.t.Error(err)
		return rcOnly(0x101)
	}
	z, err := f.priv.ECDH(qe)
	if err != nil {
		f.t.Error(err)
		return rcOnly(0x101)
	}
	salt := KDFe(crypto.SHA256, z, "SECRET", x, f.srkPub.X, 256)
	f.nonceTPM = make([]byte, 32)
	_, _ = rand.Read(f.nonceTPM)
	f.sessKey = KDFa(crypto.SHA256, salt, "ATH", f.nonceTPM, nonceCaller, 256)
	f.policy = typ == 1
	h := uint32(fakeSess)
	if f.policy {
		h = fakePol
	}
	var out buf
	out.tpm2b(f.nonceTPM)
	return okResp(false, []uint32{h}, out)
}

func TestSaltedSessionUnsealFake(t *testing.T) {
	f, tp := newSessionTPM(t)
	secret := []byte("the sealed secret, 32 bytes long")
	auth := []byte("object-auth\x00\x00") // trailing zeros are dropped by the TPM
	f.auths[uint32(fakeObj)] = auth
	f.handler = func(cc uint32, hs []uint32, p []byte) ([]byte, uint32) {
		if cc != ccUnseal || len(p) != 0 {
			t.Errorf("unexpected cc 0x%X params %x", cc, p)
		}
		var b buf
		b.tpm2b(secret)
		return b, 0
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if s.Handle() != fakeSess {
		t.Fatalf("handle 0x%X", s.Handle())
	}
	for i := 0; i < 2; i++ { // the second use exercises the rolled nonceTPM
		got, err := tp.Unseal(fakeObj, s.WithAuth(auth))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("unsealed %q", got)
		}
		// Unseal has no command parameters: continueSession|encrypt only.
		if f.lastAttrs != 0x41 {
			t.Fatalf("session attributes 0x%02X, want 0x41", f.lastAttrs)
		}
	}
	for _, raw := range f.rsps {
		if bytes.Contains(raw, secret) {
			t.Fatal("sealed plaintext crossed the wire in a response")
		}
	}
	for _, raw := range f.cmds {
		if bytes.Contains(raw, []byte("object-auth")) {
			t.Fatal("authValue crossed the wire")
		}
	}

	// Wrong auth: an RCError; the TPM keeps nonceTPM, so the same session
	// still works with the right auth.
	_, err = tp.Unseal(fakeObj, s.WithAuth([]byte("wrong")))
	var rc *RCError
	if !errors.As(err, &rc) || !rc.IsAuthFail() {
		t.Fatalf("wrong auth: %v", err)
	}
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err != nil {
		t.Fatalf("after a failure: %v", err)
	}

	// A response whose HMAC does not verify is refused and the session is
	// unusable afterwards (its nonces can no longer be trusted).
	f.tamper = true
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Fatalf("tampered response: %v", err)
	}
	n := len(f.cmds)
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err == nil || len(f.cmds) != n {
		t.Fatalf("broken session used again: %v", err)
	}
}

// TestSessionAbandonedAfterLostResponse: when a response cannot be parsed
// the TPM may have rolled its nonce, so the session refuses further use
// instead of sending a stale HMAC (which a DA-protected object would count
// as a wrong-auth attempt).
func TestSessionAbandonedAfterLostResponse(t *testing.T) {
	f, tp := newSessionTPM(t)
	auth := []byte("auth")
	f.auths[uint32(fakeObj)] = auth
	f.handler = func(uint32, []uint32, []byte) ([]byte, uint32) {
		var b buf
		b.tpm2b([]byte("data"))
		return b, 0
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	f.garble = true
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err == nil {
		t.Fatal("garbled response accepted")
	}
	n := len(f.cmds)
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err == nil || !strings.Contains(err.Error(), "start a new session") || len(f.cmds) != n {
		t.Fatalf("session reused after a lost response: %v (%d commands sent)", err, len(f.cmds)-n)
	}
	// A TPM error response is a known outcome: the session survives.
	s2, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tp.Unseal(fakeObj, s2.WithAuth([]byte("wrong"))); err == nil {
		t.Fatal("wrong auth accepted")
	}
	if _, err := tp.Unseal(fakeObj, s2.WithAuth(auth)); err != nil {
		t.Fatal(err)
	}
}

func TestSaltedSessionCreateEncryptsSensitive(t *testing.T) {
	f, tp := newSessionTPM(t)
	secret := []byte("sealed-data-that-must-stay-secret")
	objAuth := []byte("new-object-auth")
	outPriv := []byte("opaque private blob from the tpm")
	f.handler = func(cc uint32, hs []uint32, p []byte) ([]byte, uint32) {
		if cc != ccCreate || hs[0] != uint32(fakeSRK) {
			t.Errorf("cc 0x%X handles %x", cc, hs)
		}
		if want := createParams(objAuth, secret, sealedTemplate(false)); !bytes.Equal(p, want) {
			t.Errorf("decrypted Create params\n got %x\nwant %x", p, want)
		}
		var b buf
		b.tpm2b(outPriv)
		b.tpm2b(sealedTemplate(false))
		b.u16(0)
		b.u16(0)
		b.u16(0x8021)
		b.u32(uint32(RHOwner))
		b.u16(0)
		return b, 0
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := tp.CreateSealed(fakeSRK, secret, objAuth, false, s.WithAuth(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv, outPriv) || pub.Type != AlgKeyedHash {
		t.Fatalf("Create result %x %+v", priv, pub)
	}
	if f.lastAttrs != 0x61 { // continueSession|decrypt|encrypt
		t.Fatalf("attributes 0x%02X, want 0x61", f.lastAttrs)
	}
	last := f.cmds[len(f.cmds)-1]
	if bytes.Contains(last, secret) || bytes.Contains(last, objAuth) {
		t.Fatal("Create sent the sensitive area in clear")
	}
	if bytes.Contains(f.rsps[len(f.rsps)-1], outPriv) {
		t.Fatal("outPrivate not encrypted in the response")
	}
}

func TestPolicyAuthValueFake(t *testing.T) {
	f, tp := newSessionTPM(t)
	auth := []byte("pin-derived-auth")
	f.auths[uint32(fakeObj)] = auth
	f.handler = func(uint32, []uint32, []byte) ([]byte, uint32) {
		var b buf
		b.tpm2b([]byte("x"))
		return b, 0
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, true)
	if err != nil {
		t.Fatal(err)
	}
	if s.Handle() != fakePol {
		t.Fatalf("handle 0x%X", s.Handle())
	}
	if err := tp.PolicyAuthValue(s); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err != nil {
		t.Fatal(err)
	}
	// The TPM reset the policy after that use: without a new
	// PolicyAuthValue the HMAC key no longer includes the authValue, and
	// the client must agree.
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err != nil {
		t.Fatalf("policy session without PolicyAuthValue: %v", err)
	}
	if err := tp.PolicyAuthValue(s); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.Unseal(fakeObj, s.WithAuth(auth)); err != nil {
		t.Fatal(err)
	}
	hs, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.PolicyAuthValue(hs); err == nil {
		t.Fatal("PolicyAuthValue on an HMAC session accepted")
	}
}

func TestStartSaltedSessionChecksSaltKey(t *testing.T) {
	f, tp := newSessionTPM(t)
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	wrong := eccPublic(t, other.PublicKey().Bytes())
	// The public passed in must be the one recorded for the handle.
	if _, err := tp.StartSaltedSession(fakeSRK, wrong, false); err == nil {
		t.Fatal("salt public that does not match the handle accepted")
	}
	if _, err := tp.StartSaltedSession(0x80000009, f.srkPub, false); err == nil {
		t.Fatal("unknown salt handle accepted")
	}
	if len(f.cmds) != 0 {
		t.Fatalf("%d commands sent", len(f.cmds))
	}
}

// TestNVUndefineHMACBindsCheckedName: with an HMAC session the undefine is
// authorized over the name of the public area that passed the template
// check; the index is read exactly once (a second read at HMAC time could
// bind a swapped index), and no parameter-encryption bit is set (the
// command has no parameters).
func TestNVUndefineHMACBindsCheckedName(t *testing.T) {
	f, tp := newSessionTPM(t)
	ours := CounterPublic(CofferNVIndex)
	ours.Attributes |= NVWritten
	f.names[uint32(CofferNVIndex)] = ours.Name()
	f.auths[uint32(RHOwner)] = nil
	reads := 0
	f.handler = func(cc uint32, hs []uint32, p []byte) ([]byte, uint32) {
		switch cc {
		case ccNVReadPublic:
			reads++
			var b buf
			b.tpm2b(ours.marshal())
			b.tpm2b(ours.Name())
			return b, 0
		case ccNVUndefineSpace:
			if hs[0] != uint32(RHOwner) || hs[1] != uint32(CofferNVIndex) || len(p) != 0 {
				t.Errorf("undefine handles %x params %x", hs, p)
			}
			return nil, 0
		}
		t.Errorf("unexpected cc 0x%X", cc)
		return nil, 0x101
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.NVUndefine(CofferNVIndex, s.WithAuth(nil), CounterPublic(CofferNVIndex)); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Fatalf("NV_ReadPublic sent %d times, want 1", reads)
	}
	if f.lastAttrs != 0x01 {
		t.Fatalf("attributes 0x%02X, want continueSession only", f.lastAttrs)
	}
	// If the index the TPM holds differs from the one checked (swapped
	// between check and undefine), the TPM's HMAC uses the new name and
	// refuses.
	f.names[uint32(CofferNVIndex)] = append([]byte{0, 0x0B}, make([]byte, 32)...)
	err = tp.NVUndefine(CofferNVIndex, s.WithAuth(nil), CounterPublic(CofferNVIndex))
	var rc *RCError
	if !errors.As(err, &rc) || !rc.IsAuthFail() {
		t.Fatalf("swapped index: %v", err)
	}
}

func TestParamEncTable(t *testing.T) {
	for cc, want := range map[uint32]paramEnc{
		ccUnseal:          {cmd: false, rsp: true},
		ccCreate:          {cmd: true, rsp: true},
		ccLoad:            {cmd: true, rsp: true},
		ccNVUndefineSpace: {},
		ccNVIncrement:     {},
		ccNVRead:          {cmd: false, rsp: true},
		0x12345:           {},
	} {
		if got := paramEncFor(cc); got != want {
			t.Errorf("cc 0x%X: %+v want %+v", cc, got, want)
		}
	}
}

func TestLockoutStatus(t *testing.T) {
	var fixed buf
	fixed.u8(0)
	fixed.u32(capTPMProperties)
	fixed.u32(0)
	var v buf
	v.u8(0)
	v.u32(capTPMProperties)
	v.u32(4)
	for _, kv := range [][2]uint32{{0x20E, 3}, {0x20F, 3}, {0x210, 7200}, {0x211, 86400}} {
		v.u32(kv[0])
		v.u32(kv[1])
	}
	ft := &fakeTransport{replies: [][]byte{okResp(false, nil, fixed), okResp(false, nil, v)}}
	st, err := New(ft).LockoutStatus()
	if err != nil {
		t.Fatal(err)
	}
	if st.Counter != 3 || st.MaxTries != 3 || st.Interval.Seconds() != 7200 || st.Recovery.Seconds() != 86400 {
		t.Fatalf("%+v", st)
	}
	if !st.LockedOut() || st.RetryAfter().Seconds() != 7200 {
		t.Fatalf("locked %v retry %v", st.LockedOut(), st.RetryAfter())
	}
}

// TestNVCounterHMACBindsCheckedName: NVReadCounterAuth / NVIncrementAuth
// authorize over the name of the public area the caller verified (not one
// read again), so a TPM holding any other index at the handle refuses.
func TestNVCounterHMACBindsCheckedName(t *testing.T) {
	f, tp := newSessionTPM(t)
	f.nHandles[ccNVIncrement] = 2
	ours := CounterPublic(CofferNVIndex)
	ours.Attributes |= NVWritten
	f.names[uint32(CofferNVIndex)] = ours.Name()
	f.auths[uint32(CofferNVIndex)] = nil
	value := uint64(41)
	f.handler = func(cc uint32, hs []uint32, p []byte) ([]byte, uint32) {
		if hs[0] != uint32(CofferNVIndex) || hs[1] != uint32(CofferNVIndex) {
			t.Errorf("handles %x", hs)
		}
		switch cc {
		case ccNVIncrement:
			if len(p) != 0 {
				t.Errorf("increment params %x", p)
			}
			value++
			return nil, 0
		case ccNVRead:
			if !bytes.Equal(p, []byte{0, 8, 0, 0}) {
				t.Errorf("read params %x", p)
			}
			var b buf
			b.tpm2b(binary.BigEndian.AppendUint64(nil, value))
			return b, 0
		}
		t.Errorf("unexpected cc 0x%X", cc)
		return nil, 0x101
	}
	s, err := tp.StartSaltedSession(fakeSRK, f.srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.NVIncrementAuth(ours, s.WithAuth(nil)); err != nil {
		t.Fatal(err)
	}
	v, err := tp.NVReadCounterAuth(ours, s.WithAuth(nil))
	if err != nil || v != 42 {
		t.Fatalf("read %d, %v", v, err)
	}
	// The read's response parameter is encrypted on the wire.
	if f.lastAttrs&0x40 == 0 {
		t.Fatalf("NV_Read attributes 0x%02X: response not encrypted", f.lastAttrs)
	}
	last := f.rsps[len(f.rsps)-1]
	if bytes.Contains(last, binary.BigEndian.AppendUint64(nil, 42)) {
		t.Fatal("counter value visible in the response")
	}
	// The TPM now holds another index at the handle (its name differs):
	// the caller's checked name no longer matches and the HMAC fails.
	f.names[uint32(CofferNVIndex)] = CounterPublic(CofferNVIndex).Name() // unwritten
	var rc *RCError
	if _, err := tp.NVReadCounterAuth(ours, s.WithAuth(nil)); !errors.As(err, &rc) || !rc.IsAuthFail() {
		t.Fatalf("swapped index, read: %v", err)
	}
	if err := tp.NVIncrementAuth(ours, s.WithAuth(nil)); !errors.As(err, &rc) || !rc.IsAuthFail() {
		t.Fatalf("swapped index, increment: %v", err)
	}
	if value != 42 {
		t.Fatalf("swapped index was incremented (%d)", value)
	}
	// A public area without a SHA-256 name (nothing to bind) is refused
	// before anything is sent.
	n := len(f.cmds)
	other := ours
	other.NameAlg = 0x0004
	if _, err := tp.NVReadCounterAuth(other, s.WithAuth(nil)); err == nil || len(f.cmds) != n {
		t.Fatalf("non-coffer pub: %v, %d commands sent", err, len(f.cmds)-n)
	}
}
