//go:build realhw

package main

// Minimal TPM 2.0 marshalling for the probe: only the commands the spike
// needs. Values are from TCG TPM 2.0 Library Part 2 (structures) and Part 3
// (commands); see the findings doc for the references.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	stNoSessions = 0x8001 // TPM_ST_NO_SESSIONS
	stSessions   = 0x8002 // TPM_ST_SESSIONS

	ccNVUndefineSpace = 0x00000122
	ccNVDefineSpace   = 0x0000012A
	ccCreatePrimary   = 0x00000131
	ccNVIncrement     = 0x00000134
	ccCreate          = 0x00000153
	ccLoad            = 0x00000157
	ccUnseal          = 0x0000015E
	ccFlushContext    = 0x00000165
	ccNVRead          = 0x0000014E
	ccNVReadPublic    = 0x00000169
	ccReadPublic      = 0x00000173
	ccGetCapability   = 0x0000017A

	rhOwner       = 0x40000001 // TPM_RH_OWNER
	rsPW          = 0x40000009 // TPM_RS_PW (password session)
	rhEndorsement = 0x4000000B // TPM_RH_ENDORSEMENT

	capHandles       = 0x00000001 // TPM_CAP_HANDLES
	capTPMProperties = 0x00000006 // TPM_CAP_TPM_PROPERTIES
	ptFixed          = 0x00000100 // PT_FIXED
	ptVar            = 0x00000200 // PT_VAR
	ptPermanent      = 0x00000200 // TPM_PT_PERMANENT

	algRSA       = 0x0001
	algKeyedHash = 0x0008
	algSHA256    = 0x000B
	algNull      = 0x0010
	algAES       = 0x0006
	algCFB       = 0x0043
	algECC       = 0x0023
	eccNistP256  = 0x0003

	// TPMA_OBJECT bits.
	objFixedTPM            = 1 << 1
	objFixedParent         = 1 << 4
	objSensitiveDataOrigin = 1 << 5
	objUserWithAuth        = 1 << 6
	objNoDA                = 1 << 10
	objRestricted          = 1 << 16
	objDecrypt             = 1 << 17

	// TPMA_NV bits.
	nvAuthWrite  = 1 << 2
	nvCounter    = 0x1 << 4 // TPM_NT_COUNTER in bits 7:4
	nvAuthRead   = 1 << 18
	nvNoDA       = 1 << 25
	nvWritten    = 1 << 29
	nvProbeAttrs = nvCounter | nvAuthRead | nvAuthWrite | nvNoDA

	// TPMA_PERMANENT bits.
	permOwnerAuthSet       = 1 << 0
	permEndorsementAuthSet = 1 << 1
	permLockoutAuthSet     = 1 << 2
	permDisableClear       = 1 << 8
	permInLockout          = 1 << 9
	permTPMGeneratedEPS    = 1 << 10

	rcSuccess = 0x000
	// TPM_E_COMMAND_BLOCKED (winerror.h): TBS refused to forward the command.
	hrCommandBlocked = 0x80280400
)

type buf []byte

func (b *buf) u8(v uint8)   { *b = append(*b, v) }
func (b *buf) u16(v uint16) { *b = binary.BigEndian.AppendUint16(*b, v) }
func (b *buf) u32(v uint32) { *b = binary.BigEndian.AppendUint32(*b, v) }
func (b *buf) tpm2b(v []byte) {
	b.u16(uint16(len(v)))
	*b = append(*b, v...)
}

// command builds a TPM command. With pw, it adds one password session with
// an EMPTY authorization value: the probe never sends any other auth.
func command(cc uint32, handles []uint32, pw bool, params []byte) []byte {
	var b buf
	tag := uint16(stNoSessions)
	if pw {
		tag = stSessions
	}
	b.u16(tag)
	b.u32(0) // size, patched below
	b.u32(cc)
	for _, h := range handles {
		b.u32(h)
	}
	if pw {
		b.u32(9)    // authorizationSize
		b.u32(rsPW) // sessionHandle
		b.u16(0)    // nonce (empty)
		b.u8(0)     // sessionAttributes
		b.u16(0)    // hmac = empty password
	}
	b = append(b, params...)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(b)))
	return b
}

// response is a parsed TPM response.
type response struct {
	tag     uint16
	rc      uint32
	handles []uint32
	params  []byte
}

func parseResponse(raw []byte, nHandles int) (response, error) {
	var r response
	if len(raw) < 10 {
		return r, fmt.Errorf("short response (%d bytes)", len(raw))
	}
	r.tag = binary.BigEndian.Uint16(raw[0:2])
	size := binary.BigEndian.Uint32(raw[2:6])
	r.rc = binary.BigEndian.Uint32(raw[6:10])
	if int(size) != len(raw) {
		return r, fmt.Errorf("response size field %d != %d bytes received", size, len(raw))
	}
	if r.rc != rcSuccess {
		return r, nil
	}
	p := raw[10:]
	for i := 0; i < nHandles; i++ {
		if len(p) < 4 {
			return r, errors.New("response truncated in handle area")
		}
		r.handles = append(r.handles, binary.BigEndian.Uint32(p))
		p = p[4:]
	}
	if r.tag == stSessions {
		if len(p) < 4 {
			return r, errors.New("response truncated at parameterSize")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if int(n) > len(p) {
			return r, errors.New("parameterSize beyond response")
		}
		p = p[:n]
	}
	r.params = p
	return r, nil
}

type reader struct {
	p   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.p) {
		r.err = errors.New("truncated")
		return nil
	}
	v := r.p[:n]
	r.p = r.p[n:]
	return v
}
func (r *reader) u8() uint8 {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}
func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}
func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}
func (r *reader) tpm2b() []byte { return r.take(int(r.u16())) }

// getCapabilityParams marshals TPM2_GetCapability parameters.
func getCapabilityParams(capability, property, count uint32) []byte {
	var b buf
	b.u32(capability)
	b.u32(property)
	b.u32(count)
	return b
}

// eccStorageTemplate is a P-256 restricted decryption (storage) key, like
// the TCG "SRK" template but with noDA and empty auth.
func eccStorageTemplate() []byte {
	var t buf
	t.u16(algECC)
	t.u16(algSHA256)
	t.u32(objFixedTPM | objFixedParent | objSensitiveDataOrigin | objUserWithAuth | objNoDA | objRestricted | objDecrypt)
	t.u16(0)       // authPolicy (empty)
	t.u16(algAES)  // symmetric.algorithm
	t.u16(128)     // symmetric.keyBits
	t.u16(algCFB)  // symmetric.mode
	t.u16(algNull) // scheme
	t.u16(eccNistP256)
	t.u16(algNull) // kdf
	t.u16(0)       // unique.x
	t.u16(0)       // unique.y
	return t
}

// sealedTemplate is a keyed-hash data object (a sealed blob) with empty
// auth, userWithAuth and noDA, no policy.
func sealedTemplate() []byte {
	var t buf
	t.u16(algKeyedHash)
	t.u16(algSHA256)
	t.u32(objFixedTPM | objFixedParent | objUserWithAuth | objNoDA)
	t.u16(0)       // authPolicy
	t.u16(algNull) // keyedHash scheme
	t.u16(0)       // unique (empty digest)
	return t
}

// sensitiveCreate marshals TPM2B_SENSITIVE_CREATE with empty userAuth.
func sensitiveCreate(data []byte) []byte {
	var in buf
	in.u16(0) // userAuth
	in.tpm2b(data)
	var b buf
	b.tpm2b(in)
	return b
}

func createPrimaryParams(template []byte) []byte {
	var b buf
	b = append(b, sensitiveCreate(nil)...)
	b.tpm2b(template)
	b.u16(0) // outsideInfo
	b.u32(0) // creationPCR: count 0
	return b
}

func createParams(template, data []byte) []byte { // same layout as CreatePrimary
	var b buf
	b = append(b, sensitiveCreate(data)...)
	b.tpm2b(template)
	b.u16(0)
	b.u32(0)
	return b
}

// nvPublic marshals TPMS_NV_PUBLIC (without the TPM2B size).
func nvPublic(index, attrs uint32, size uint16) []byte {
	var p buf
	p.u32(index)
	p.u16(algSHA256)
	p.u32(attrs)
	p.u16(0) // authPolicy: empty
	p.u16(size)
	return p
}

func nvDefineParams(index uint32) []byte {
	var b buf
	b.u16(0) // auth: empty (the index's authValue)
	b.tpm2b(nvPublic(index, nvProbeAttrs, 8))
	return b
}

type nvPub struct {
	index      uint32
	nameAlg    uint16
	attrs      uint32
	authPolicy []byte
	size       uint16
}

func parseNVPublic(params []byte) (nvPub, error) {
	r := reader{p: params}
	inner := r.tpm2b()
	if r.err != nil {
		return nvPub{}, r.err
	}
	ir := reader{p: inner}
	var n nvPub
	n.index = ir.u32()
	n.nameAlg = ir.u16()
	n.attrs = ir.u32()
	n.authPolicy = ir.tpm2b()
	n.size = ir.u16()
	return n, ir.err
}

// matchesProbeTemplate reports whether an NV public area is exactly what
// the probe defines (ignoring TPMA_NV_WRITTEN, which NV_Increment sets).
func (n nvPub) matchesProbeTemplate(index uint32) bool {
	return n.index == index && n.nameAlg == algSHA256 &&
		n.attrs&^nvWritten == nvProbeAttrs && len(n.authPolicy) == 0 && n.size == 8
}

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

// rcString decodes a TPM 2.0 response code (Part 2, TPM_RC) or a Windows
// TPM HRESULT returned in its place.
func rcString(rc uint32) string {
	switch {
	case rc == rcSuccess:
		return "TPM_RC_SUCCESS"
	case rc == hrCommandBlocked:
		return "TPM_E_COMMAND_BLOCKED (blocked by TBS)"
	case rc&0xFFFF0000 != 0:
		return "HRESULT (not a TPM_RC)"
	case rc&0x80 != 0: // format one
		base := 0x080 | rc&0x3F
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
	return "unknown"
}

// isRetry reports a warning that means "send the command again".
func isRetry(rc uint32) bool { return rc == 0x908 || rc == 0x90A || rc == 0x922 }

// isHandleMissing reports TPM_RC_HANDLE for handle 1 (the index does not
// exist), the expected NV_ReadPublic result for an undefined index.
func isHandleMissing(rc uint32) bool { return rc&0x80 != 0 && 0x080|rc&0x3F == 0x08B }
