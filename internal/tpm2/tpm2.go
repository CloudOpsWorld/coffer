// Package tpm2 is a minimal, hand-written TPM 2.0 client: command framing,
// the few commands coffer needs, and the OS transports (/dev/tpmrm0 on
// Linux, TBS on Windows). It exists instead of a third-party TPM library so
// that every byte coffer sends to the TPM can be audited in one place.
//
// References: TCG TPM 2.0 Library Part 1 (architecture), Part 2
// (structures) and Part 3 (commands).
package tpm2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Handle is a TPM_HANDLE.
type Handle uint32

// Permanent handles and coffer's NV index.
const (
	RHOwner       Handle = 0x40000001 // TPM_RH_OWNER
	RHNull        Handle = 0x40000007 // TPM_RH_NULL
	rsPW          Handle = 0x40000009 // TPM_RS_PW (password session)
	RHLockout     Handle = 0x4000000A // TPM_RH_LOCKOUT
	RHEndorsement Handle = 0x4000000B // TPM_RH_ENDORSEMENT
	RHPlatform    Handle = 0x4000000C // TPM_RH_PLATFORM

	// CofferNVIndex was coffer's single per-machine NV counter (ruling
	// R19), superseded by one index per user in 0x01AC0000-0x01AC0FFF
	// (tpmhw.NVIndexFirst; this index is the block's last). TCG owner range
	// 0x01800000-0x01BFFFFF, outside Microsoft's block. Tests use it.
	CofferNVIndex Handle = 0x01AC0FFE
)

// Structure tags and command codes (Part 2 §6.5, §6.9).
const (
	stNoSessions = 0x8001
	stSessions   = 0x8002

	ccNVUndefineSpace  = 0x00000122
	ccNVDefineSpace    = 0x0000012A
	ccCreatePrimary    = 0x00000131
	ccNVIncrement      = 0x00000134
	ccNVRead           = 0x0000014E
	ccCreate           = 0x00000153
	ccLoad             = 0x00000157
	ccUnseal           = 0x0000015E
	ccFlushContext     = 0x00000165
	ccPolicyAuthValue  = 0x0000016B
	ccNVReadPublic     = 0x00000169
	ccStartAuthSession = 0x00000176
	ccGetCapability    = 0x0000017A
	ccGetRandom        = 0x0000017B

	capTPMProperties = 0x00000006
	ptFixed          = 0x00000100
	ptVar            = 0x00000200

	ptLockoutCounter  = 0x0000020E // TPM_PT_LOCKOUT_COUNTER
	ptMaxAuthFail     = 0x0000020F // TPM_PT_MAX_AUTH_FAIL
	ptLockoutInterval = 0x00000210 // TPM_PT_LOCKOUT_INTERVAL (seconds)
	ptLockoutRecovery = 0x00000211 // TPM_PT_LOCKOUT_RECOVERY (seconds)
)

// ErrNoTPM: this platform or machine has no usable TPM 2.0.
var ErrNoTPM = errors.New("tpm2: no TPM 2.0 available")

// ErrForeignIndex: an NV index exists at the handle but its public area is
// not the one expected, so coffer did not create it and must not touch it.
var ErrForeignIndex = errors.New("tpm2: NV index public area does not match coffer's; refusing to touch it")

// Transport sends one complete TPM command and returns the complete
// response. Implementations need not be safe for concurrent use: TPM
// serializes calls.
type Transport interface {
	Send(cmd []byte) ([]byte, error)
	Close() error
}

// TPM is a client over one transport. Its methods are safe for concurrent
// use (each command runs under a mutex).
type TPM struct {
	mu    sync.Mutex
	tr    Transport
	names map[Handle][]byte // names of transient objects this client loaded

	ops sync.Mutex // LockOps: one multi-command operation at a time
}

// LockOps takes the TPM's operation lock and returns its unlock. Callers
// that run a sequence of commands holding several transient objects
// (CreatePrimary, a session, Load, Unseal) take it so that two such
// sequences on one TPM never interleave and exhaust its object slots
// (TPM_RC_OBJECT_MEMORY, which is not retried). It is separate from the
// per-command lock that every command takes, and it lives in the TPM, so
// nothing outside it keeps a closed TPM reachable (audit D-05).
func (t *TPM) LockOps() (unlock func()) {
	t.ops.Lock()
	return t.ops.Unlock
}

// New wraps a transport.
func New(t Transport) *TPM { return &TPM{tr: t, names: map[Handle][]byte{}} }

// Close closes the transport. Loaded objects are not flushed; callers flush
// what they load (the Linux resource manager and TBS also flush a closed
// connection's objects).
func (t *TPM) Close() error { return t.tr.Close() }

// RCError is a non-success TPM response code (Part 2 §6.6), or on Windows
// an HRESULT that TBS placed in the response code field.
type RCError struct{ Code uint32 }

const (
	rcFmt1       = 0x080
	rcHandleBase = 0x08B // TPM_RC_HANDLE
	rcAuthFail   = 0x08E // TPM_RC_AUTH_FAIL
	rcBadAuth    = 0x0A2 // TPM_RC_BAD_AUTH
	rcNVUninit   = 0x14A // TPM_RC_NV_UNINITIALIZED
	rcNVDefined  = 0x14C // TPM_RC_NV_DEFINED
	rcLockout    = 0x921 // TPM_RC_LOCKOUT
	rcYielded    = 0x908
	rcTesting    = 0x90A
	rcRetry      = 0x922

	// TPM_E_COMMAND_BLOCKED (winerror.h): TBS refused the command.
	hrCommandBlocked = 0x80280400
)

func (e *RCError) isTPM() bool  { return e.Code&0xFFFFF000 == 0 }
func (e *RCError) isFmt1() bool { return e.isTPM() && e.Code&rcFmt1 != 0 }

// fmt1Base is the format-one error number with the parameter/handle/
// session position bits removed.
func (e *RCError) fmt1Base() uint32 { return rcFmt1 | e.Code&0x3F }

// IsLockout: TPM_RC_LOCKOUT, the TPM is in dictionary-attack lockout.
func (e *RCError) IsLockout() bool { return e.isTPM() && e.Code == rcLockout }

// IsAuthFail: the authorization value was wrong. This is TPM_RC_AUTH_FAIL
// (DA-protected object; counts toward lockout) or TPM_RC_BAD_AUTH (noDA
// object, or a policy session's authValue check).
func (e *RCError) IsAuthFail() bool {
	return e.isFmt1() && (e.fmt1Base() == rcAuthFail || e.fmt1Base() == rcBadAuth)
}

// IsHandle: TPM_RC_HANDLE at any position. NV_ReadPublic returns it for an
// index that is not defined, Load/Unseal for an object that is gone.
func (e *RCError) IsHandle() bool { return e.isFmt1() && e.fmt1Base() == rcHandleBase }

// IsNVDefined: TPM_RC_NV_DEFINED, the index already exists.
func (e *RCError) IsNVDefined() bool { return e.isTPM() && e.Code == rcNVDefined }

// IsNVUninitialized: TPM_RC_NV_UNINITIALIZED, the index was never written
// (for a counter: never incremented).
func (e *RCError) IsNVUninitialized() bool { return e.isTPM() && e.Code == rcNVUninit }

// IsCommandBlocked: Windows TBS refused to forward the command.
func (e *RCError) IsCommandBlocked() bool { return e.Code == hrCommandBlocked }

func (e *RCError) isRetry() bool {
	return e.isTPM() && (e.Code == rcYielded || e.Code == rcTesting || e.Code == rcRetry)
}

func (e *RCError) Error() string { return fmt.Sprintf("tpm2: 0x%X %s", e.Code, rcString(e.Code)) }

var fmt1Names = map[uint32]string{
	0x081: "ASYMMETRIC", 0x082: "ATTRIBUTES", 0x083: "HASH", 0x084: "VALUE", 0x085: "HIERARCHY",
	0x087: "KEY_SIZE", 0x088: "MGF", 0x089: "MODE", 0x08A: "TYPE", 0x08B: "HANDLE", 0x08C: "KDF",
	0x08D: "RANGE", 0x08E: "AUTH_FAIL", 0x08F: "NONCE", 0x090: "PP", 0x092: "SCHEME", 0x095: "SIZE",
	0x096: "SYMMETRIC", 0x097: "TAG", 0x098: "SELECTOR", 0x09A: "INSUFFICIENT", 0x09B: "SIGNATURE",
	0x09C: "KEY", 0x09D: "POLICY_FAIL", 0x09F: "INTEGRITY", 0x0A0: "TICKET", 0x0A1: "RESERVED_BITS",
	0x0A2: "BAD_AUTH", 0x0A3: "EXPIRED", 0x0A4: "POLICY_CC", 0x0A5: "BINDING", 0x0A6: "CURVE",
	0x0A7: "ECC_POINT",
}

var fmt0Names = map[uint32]string{
	0x100: "INITIALIZE", 0x101: "FAILURE", 0x103: "SEQUENCE", 0x10B: "PRIVATE", 0x119: "HMAC",
	0x120: "DISABLED", 0x121: "EXCLUSIVE", 0x124: "AUTH_TYPE", 0x125: "AUTH_MISSING", 0x126: "POLICY",
	0x127: "PCR", 0x128: "PCR_CHANGED", 0x12D: "UPGRADE", 0x12E: "TOO_MANY_CONTEXTS",
	0x12F: "AUTH_UNAVAILABLE", 0x130: "REBOOT", 0x131: "UNBALANCED", 0x142: "COMMAND_SIZE",
	0x143: "COMMAND_CODE", 0x144: "AUTHSIZE", 0x145: "AUTH_CONTEXT", 0x146: "NV_RANGE",
	0x147: "NV_SIZE", 0x148: "NV_LOCKED", 0x149: "NV_AUTHORIZATION", 0x14A: "NV_UNINITIALIZED",
	0x14B: "NV_SPACE", 0x14C: "NV_DEFINED", 0x150: "BAD_CONTEXT", 0x151: "CPHASH", 0x152: "PARENT",
	0x153: "NEEDS_TEST", 0x154: "NO_RESULT", 0x155: "SENSITIVE",
	0x901: "CONTEXT_GAP", 0x902: "OBJECT_MEMORY", 0x903: "SESSION_MEMORY", 0x904: "MEMORY",
	0x905: "SESSION_HANDLES", 0x906: "OBJECT_HANDLES", 0x907: "LOCALITY", 0x908: "YIELDED",
	0x909: "CANCELED", 0x90A: "TESTING", 0x921: "LOCKOUT", 0x922: "RETRY", 0x923: "NV_UNAVAILABLE",
}

// rcString names a response code (taken from the Task 1 probe).
func rcString(rc uint32) string {
	switch {
	case rc == 0:
		return "TPM_RC_SUCCESS"
	case rc == hrCommandBlocked:
		return "TPM_E_COMMAND_BLOCKED (blocked by Windows TBS)"
	case rc&0xFFFFF000 != 0:
		return fmt.Sprintf("HRESULT 0x%08X (not a TPM_RC)", rc)
	case rc&rcFmt1 != 0:
		base := rcFmt1 | rc&0x3F
		name := fmt1Names[base]
		if name == "" {
			name = fmt.Sprintf("fmt1 0x%03X", base)
		}
		n := (rc >> 8) & 0xF
		switch {
		case rc&0x40 != 0:
			return fmt.Sprintf("TPM_RC_%s (parameter %d)", name, n)
		case rc&0x800 != 0:
			return fmt.Sprintf("TPM_RC_%s (session %d)", name, n&7)
		case n != 0:
			return fmt.Sprintf("TPM_RC_%s (handle %d)", name, n&7)
		}
		return "TPM_RC_" + name
	case rc&0x100 != 0 && rc&0x400 != 0:
		return fmt.Sprintf("vendor-defined 0x%X", rc)
	}
	if name := fmt0Names[rc&0xFFF]; name != "" {
		return "TPM_RC_" + name
	}
	return "unknown response code"
}

// Session authorizes one handle of a command. Implementations live in
// this package: PasswordSession here, salted HMAC and policy sessions in
// session.go. The interface is sealed (unexported methods).
//
// run drives a command's sessions in this order (TCG TPM 2.0 Part 1 §19.6
// and §21):
//
//  1. begin, per session: start a command attempt (fresh nonceCaller) and
//     say whether this session encrypts the first command parameter and/or
//     decrypts the first response parameter. run offers parameter
//     encryption only to the first session and only where the command's
//     first parameter is a TPM2B (paramEncFor); the TPM rejects the
//     decrypt/encrypt attribute anywhere else.
//  2. encrypt: the first command parameter's data bytes, in place.
//  3. authCommand, per session: the TPMS_AUTH_COMMAND, whose HMAC covers
//     the on-wire (encrypted) parameters.
//  4. authResponse, per session: check the TPMS_AUTH_RESPONSE over the
//     on-wire response parameters and take the new nonceTPM.
//  5. decrypt: the first response parameter, only after every check.
//
// names are the names of all the command's handles, filled only when a
// session's needsNames reports true. abandon is called when the outcome of
// a command is unknown (transport error, unparsable response): the TPM may
// have run it and rolled its nonce, so the session must not be reused (a
// stale nonce would fail the next HMAC, which a DA-protected object counts
// as a wrong-auth attempt).
type Session interface {
	needsNames() bool
	begin(allowCmd, allowRsp bool) (encCmd, decRsp bool, err error)
	encrypt(p []byte) error
	authCommand(cc uint32, names [][]byte, params []byte) (area []byte, err error)
	authResponse(cc uint32, params, area []byte) error
	decrypt(p []byte) error
	abandon(err error)
	// wipe clears the session's copy of the authValue when the command
	// is done (run defers it); the authorization is then used up and
	// begin refuses it, so a zeroed authValue is never sent (it would be
	// a wrong-auth attempt counting toward the DA lockout). Audit D-06.
	wipe()
}

// errUsed: an authorization (WithAuth, PasswordSession) authorizes one
// command; its authValue copy is wiped afterwards.
var errUsed = errors.New("tpm2: authorization already used (its authValue copy was wiped); make a new one for each command")

type passwordSession struct {
	auth []byte
	used bool
}

// PasswordSession authorizes one command with a plaintext authValue
// (TPM_RS_PW). The value crosses the bus in clear; use a salted session
// (StartSaltedSession) for secrets. The copy of auth it keeps is wiped
// when the command is done.
func PasswordSession(auth []byte) Session {
	return &passwordSession{auth: append([]byte(nil), auth...)}
}

func (*passwordSession) needsNames() bool { return false }
func (s *passwordSession) begin(bool, bool) (bool, bool, error) {
	if s.used {
		return false, false, errUsed
	}
	return false, false, nil
}
func (*passwordSession) encrypt([]byte) error {
	return errors.New("tpm2: password session cannot encrypt")
}
func (*passwordSession) abandon(error) {}

func (s *passwordSession) wipe() {
	clear(s.auth)
	s.auth, s.used = nil, true
}

func (*passwordSession) decrypt([]byte) error {
	return errors.New("tpm2: password session cannot decrypt")
}

func (s *passwordSession) authCommand(uint32, [][]byte, []byte) ([]byte, error) {
	if s.used {
		return nil, errUsed
	}
	if len(s.auth) > maxDigest {
		return nil, fmt.Errorf("tpm2: authValue of %d bytes over the %d-byte limit", len(s.auth), maxDigest)
	}
	b := make(buf, 0, 4+2+1+2+len(s.auth)) // exact: no reallocation copy
	b.u32(uint32(rsPW))
	b.u16(0) // nonceCaller: empty
	b.u8(0)  // sessionAttributes
	b.tpm2b(s.auth)
	return b, nil
}

func (*passwordSession) authResponse(_ uint32, _, area []byte) error {
	// TPMS_AUTH_RESPONSE for TPM_RS_PW: empty nonce, attributes, empty hmac.
	r := reader{p: area}
	nonce := r.tpm2b(maxDigest)
	_ = r.u8()
	hmac := r.tpm2b(maxDigest)
	if err := r.end(); err != nil {
		return err
	}
	if len(nonce) != 0 || len(hmac) != 0 {
		return errors.New("tpm2: password session response carries a nonce or HMAC")
	}
	return nil
}

// paramEnc says whether a command's first command / response parameter is
// a TPM2B, i.e. whether a session may set decrypt / encrypt on it (Part 3,
// each command's parameter table). Commands not listed allow neither.
type paramEnc struct{ cmd, rsp bool }

var paramEncTable = map[uint32]paramEnc{
	ccCreatePrimary:   {cmd: true, rsp: true},  // inSensitive / outPublic
	ccCreate:          {cmd: true, rsp: true},  // inSensitive / outPrivate
	ccLoad:            {cmd: true, rsp: true},  // inPrivate / name
	ccUnseal:          {cmd: false, rsp: true}, // (no parameters) / outData
	ccNVDefineSpace:   {cmd: true, rsp: false}, // auth / (none)
	ccNVRead:          {cmd: false, rsp: true}, // size (UINT16) / data
	ccNVUndefineSpace: {},                      // no parameters either way
	ccNVIncrement:     {},
}

func paramEncFor(cc uint32) paramEnc { return paramEncTable[cc] }

// firstTPM2B returns the data bytes of the TPM2B at the start of p.
func firstTPM2B(p []byte) ([]byte, error) {
	if len(p) < 2 {
		return nil, errors.New("tpm2: first parameter is not a TPM2B")
	}
	n := int(binary.BigEndian.Uint16(p))
	if n > len(p)-2 {
		return nil, errors.New("tpm2: first parameter TPM2B overruns the parameters")
	}
	return p[2 : 2+n], nil
}

// cmdSpec describes one command.
type cmdSpec struct {
	cc       uint32
	handles  []Handle
	sessions []Session // one per authorized handle, in handle order
	params   []byte
	nOutH    int      // handles in the response
	names    [][]byte // handle names to authorize over; nil: look them up
}

// run sends a command and returns the response handles and parameters.
// TPM warnings meaning "try again" are retried a few times. The command
// buffer (which may hold secrets) is cleared after sending; c.params is
// never modified (encryption works on a copy, since a retry reuses it).
func (t *TPM) run(c cmdSpec) ([]Handle, []byte, error) {
	if len(c.sessions) > 3 || len(c.sessions) > len(c.handles) {
		return nil, nil, errors.New("tpm2: bad session count")
	}
	names := c.names
	if names == nil {
		for _, s := range c.sessions {
			if s.needsNames() {
				names = t.handleNames(c.handles)
				break
			}
		}
	} else if len(names) != len(c.handles) {
		return nil, nil, errors.New("tpm2: names do not match the handles")
	}
	pe := paramEncFor(c.cc)
	defer wipeAll(c.sessions)
	t.mu.Lock()
	defer t.mu.Unlock()
	for attempt := 0; ; attempt++ {
		params := append([]byte(nil), c.params...)
		encIdx, decIdx := -1, -1
		for i, s := range c.sessions {
			e, d, err := s.begin(i == 0 && pe.cmd, i == 0 && pe.rsp)
			if err != nil {
				clear(params)
				return nil, nil, err
			}
			if e {
				encIdx = i
			}
			if d {
				decIdx = i
			}
		}
		if encIdx >= 0 {
			p, err := firstTPM2B(params)
			if err == nil {
				err = c.sessions[encIdx].encrypt(p)
			}
			if err != nil {
				clear(params)
				return nil, nil, err
			}
		}
		// The auth areas and the command are built in buffers of their
		// final size, so no reallocation leaves a copy of a password
		// session's authValue or of the parameters behind (audit D-06).
		areas := make([][]byte, 0, len(c.sessions))
		authLen := 0
		for _, s := range c.sessions {
			area, err := s.authCommand(c.cc, names, params)
			if err != nil {
				clearAll(areas)
				clear(params)
				return nil, nil, err
			}
			areas = append(areas, area)
			authLen += len(area)
		}
		auth := make(buf, 0, authLen)
		for _, a := range areas {
			auth = append(auth, a...)
		}
		clearAll(areas)
		b := make(buf, 0, 10+4*len(c.handles)+4+len(auth)+len(params))
		if len(c.sessions) > 0 {
			b.u16(stSessions)
		} else {
			b.u16(stNoSessions)
		}
		b.u32(0)
		b.u32(c.cc)
		for _, h := range c.handles {
			b.u32(uint32(h))
		}
		if len(c.sessions) > 0 {
			b.u32(uint32(len(auth)))
			b = append(b, auth...)
		}
		b = append(b, params...)
		clear(params)
		clear(auth)
		if len(b) > maxCommand {
			clear(b)
			return nil, nil, fmt.Errorf("tpm2: command of %d bytes too large", len(b))
		}
		binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
		raw, err := t.tr.Send(b)
		clear(b)
		if err != nil {
			abandonAll(c.sessions, err)
			return nil, nil, err
		}
		hs, rp, areas, err := parseResponse(raw, c.nOutH, len(c.sessions))
		var rc *RCError
		if errors.As(err, &rc) && rc.isRetry() && attempt < 4 {
			time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
			continue
		}
		if err != nil {
			if rc == nil { // not a TPM response code: outcome unknown
				abandonAll(c.sessions, err)
			}
			return nil, nil, err
		}
		for i, s := range c.sessions {
			if err := s.authResponse(c.cc, rp, areas[i]); err != nil {
				clear(raw)
				return nil, nil, err
			}
		}
		if decIdx >= 0 {
			out := append([]byte(nil), rp...)
			clear(raw)
			p, err := firstTPM2B(out)
			if err == nil {
				err = c.sessions[decIdx].decrypt(p)
			}
			if err != nil {
				clear(out)
				return nil, nil, err
			}
			rp = out
		}
		return hs, rp, nil
	}
}

func wipeAll(ss []Session) {
	for _, s := range ss {
		s.wipe()
	}
}

func clearAll(bs [][]byte) {
	for _, b := range bs {
		clear(b)
	}
}

func abandonAll(ss []Session, err error) {
	for _, s := range ss {
		s.abandon(err)
	}
}

// handleNames returns the names of handles for HMAC computation: a
// permanent handle's name is the handle itself; a transient object's is
// the name recorded when it was created or loaded; an NV index's is read
// from the TPM. Unknown names are nil (the session then fails).
func (t *TPM) handleNames(hs []Handle) [][]byte {
	out := make([][]byte, len(hs))
	for i, h := range hs {
		switch h >> 24 {
		case 0x40:
			out[i] = binary.BigEndian.AppendUint32(nil, uint32(h))
		case 0x01:
			if p, err := t.NVReadPublic(h); err == nil {
				out[i] = p.Name()
			}
		default:
			t.mu.Lock()
			out[i] = t.names[h]
			t.mu.Unlock()
		}
	}
	return out
}

// parseResponse validates the response header and splits the response
// into handles, parameters and one auth area per session. A non-success
// response code is returned as *RCError.
func parseResponse(raw []byte, nHandles, nSessions int) ([]Handle, []byte, [][]byte, error) {
	if len(raw) > maxResponse {
		return nil, nil, nil, fmt.Errorf("tpm2: response of %d bytes over the limit", len(raw))
	}
	r := reader{p: raw}
	tag := r.u16()
	size := r.u32()
	rc := r.u32()
	if r.err != nil {
		return nil, nil, nil, fmt.Errorf("tpm2: short response (%d bytes)", len(raw))
	}
	if int64(size) != int64(len(raw)) {
		return nil, nil, nil, fmt.Errorf("tpm2: response size field %d != %d bytes received", size, len(raw))
	}
	if tag != stNoSessions && tag != stSessions {
		return nil, nil, nil, fmt.Errorf("tpm2: bad response tag 0x%04X", tag)
	}
	if rc != 0 {
		return nil, nil, nil, &RCError{Code: rc}
	}
	if (nSessions > 0) != (tag == stSessions) {
		return nil, nil, nil, fmt.Errorf("tpm2: response tag 0x%04X does not match the command's sessions", tag)
	}
	hs := make([]Handle, 0, nHandles)
	for i := 0; i < nHandles; i++ {
		hs = append(hs, Handle(r.u32()))
	}
	if r.err != nil {
		return nil, nil, nil, errors.New("tpm2: response truncated in the handle area")
	}
	if nSessions == 0 {
		return hs, r.p, nil, nil
	}
	n := r.u32()
	if r.err != nil || int64(n) > int64(len(r.p)) {
		return nil, nil, nil, errors.New("tpm2: response parameterSize beyond the response")
	}
	params := r.take(int(n))
	areas := make([][]byte, 0, nSessions)
	for i := 0; i < nSessions; i++ {
		start := r.p
		_ = r.tpm2b(maxDigest) // nonceTPM
		_ = r.u8()             // sessionAttributes
		_ = r.tpm2b(maxDigest) // hmac
		if r.err != nil {
			return nil, nil, nil, errors.New("tpm2: response truncated in the authorization area")
		}
		areas = append(areas, start[:len(start)-len(r.p)])
	}
	if err := r.end(); err != nil {
		return nil, nil, nil, err
	}
	return hs, params, areas, nil
}
