package tpm2

// Big-endian TPM 2.0 wire encoding (TCG TPM 2.0 Library Part 1 §18 and
// Part 2 structure definitions). Every length read from the TPM is checked
// against the bytes actually present and against a per-type cap before any
// slice is taken; nothing is allocated from an untrusted size.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Size caps (bytes). The TPM's own limits are smaller; these only stop a
// malformed or hostile response from making the parser misbehave.
const (
	maxResponse = 4096 // whole response; kernel TPM_BUFSIZE and TBS both use 4096
	maxCommand  = 4096 // whole command; same limit
	maxBuffer   = 1024 // TPM2B_MAX_BUFFER / sensitive data / NV data
	maxDigest   = 64   // TPM2B_DIGEST, TPM2B_NONCE, TPM2B_AUTH
	maxName     = 2 + maxDigest
	maxPublic   = 1024 // TPM2B_PUBLIC payload (an RSA-4096 public is ~0x230)
	maxPrivate  = 1024 // TPM2B_PRIVATE payload
	maxECCParam = 66   // P-521 coordinate
	maxRandom   = 1024 // GetRandom request cap
)

var errTruncated = errors.New("tpm2: truncated or malformed TPM data")

type buf []byte

func (b *buf) u8(v uint8)   { *b = append(*b, v) }
func (b *buf) u16(v uint16) { *b = binary.BigEndian.AppendUint16(*b, v) }
func (b *buf) u32(v uint32) { *b = binary.BigEndian.AppendUint32(*b, v) }

// tpm2b appends a TPM2B (u16 size || bytes). Callers keep v under 64 KiB;
// every TPM2B this package sends is far smaller (see the input checks).
func (b *buf) tpm2b(v []byte) {
	b.u16(uint16(len(v)))
	*b = append(*b, v...)
}

// reader consumes a byte slice; the first error sticks and later reads
// return zero values.
type reader struct {
	p   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.p) {
		r.err = errTruncated
		return nil
	}
	v := r.p[:n:n]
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

// tpm2b reads a TPM2B whose size must not exceed limit. The result aliases
// the input (no allocation); it is never nil on success.
func (r *reader) tpm2b(limit int) []byte {
	n := int(r.u16())
	if r.err != nil {
		return nil
	}
	if n > limit {
		r.err = fmt.Errorf("tpm2: TPM2B size %d over the %d-byte limit", n, limit)
		return nil
	}
	v := r.take(n)
	if v == nil && r.err == nil {
		v = []byte{}
	}
	return v
}

// end fails unless the whole input was consumed.
func (r *reader) end() error {
	if r.err == nil && len(r.p) != 0 {
		r.err = fmt.Errorf("tpm2: %d unexpected trailing bytes", len(r.p))
	}
	return r.err
}

// Algorithm identifiers (TPM_ALG_ID, Part 2 §6.3).
const (
	AlgRSA       uint16 = 0x0001
	AlgAES       uint16 = 0x0006
	AlgKeyedHash uint16 = 0x0008
	AlgSHA256    uint16 = 0x000B
	AlgNull      uint16 = 0x0010
	AlgECC       uint16 = 0x0023
	AlgCFB       uint16 = 0x0043

	ECCNistP256 uint16 = 0x0003 // TPM_ECC_NIST_P256
)

// TPMA_OBJECT bits (Part 2 §8.3).
const (
	objFixedTPM            = 1 << 1
	objFixedParent         = 1 << 4
	objSensitiveDataOrigin = 1 << 5
	objUserWithAuth        = 1 << 6
	objNoDA                = 1 << 10
	objRestricted          = 1 << 16
	objDecrypt             = 1 << 17
)

// SymDef is TPMT_SYM_DEF_OBJECT (algorithm NULL means no further fields).
type SymDef struct {
	Alg, KeyBits, Mode uint16
}

// Public is a parsed TPMT_PUBLIC. Only the types this client creates are
// understood: ECC (storage keys) and KEYEDHASH (sealed data objects). The
// exact bytes are kept so the structure can be sent back unchanged (Load)
// and hashed into the object's name.
type Public struct {
	Type       uint16
	NameAlg    uint16
	Attributes uint32
	AuthPolicy []byte
	Symmetric  SymDef // ECC only
	CurveID    uint16 // ECC only
	X, Y       []byte // ECC only: TPMS_ECC_POINT (unique)
	raw        []byte
}

// Bytes returns the TPMT_PUBLIC encoding (without the TPM2B size).
func (p Public) Bytes() []byte { return append([]byte(nil), p.raw...) }

// Name returns the object's TPM name: nameAlg || H_nameAlg(TPMT_PUBLIC)
// (Part 1 §16). Only SHA-256 names are produced; nil for anything else.
func (p Public) Name() []byte {
	if p.NameAlg != AlgSHA256 || p.raw == nil {
		return nil
	}
	h := sha256.Sum256(p.raw)
	return append([]byte{byte(AlgSHA256 >> 8), byte(AlgSHA256)}, h[:]...)
}

// ParsePublic parses a TPMT_PUBLIC (no TPM2B size prefix). It refuses
// trailing bytes and object types other than ECC and KEYEDHASH.
func ParsePublic(b []byte) (Public, error) {
	if len(b) > maxPublic {
		return Public{}, fmt.Errorf("tpm2: public area of %d bytes over the limit", len(b))
	}
	r := reader{p: b}
	var p Public
	p.Type = r.u16()
	p.NameAlg = r.u16()
	p.Attributes = r.u32()
	p.AuthPolicy = r.tpm2b(maxDigest)
	if r.err != nil {
		return Public{}, r.err
	}
	switch p.Type {
	case AlgECC:
		p.Symmetric.Alg = r.u16()
		if p.Symmetric.Alg != AlgNull {
			p.Symmetric.KeyBits = r.u16()
			p.Symmetric.Mode = r.u16()
		}
		if scheme := r.u16(); scheme != AlgNull && r.err == nil {
			_ = r.u16() // TPMU_ASYM_SCHEME details: hashAlg
		}
		p.CurveID = r.u16()
		if kdf := r.u16(); kdf != AlgNull && r.err == nil {
			_ = r.u16() // TPMT_KDF_SCHEME details: hashAlg
		}
		p.X = r.tpm2b(maxECCParam)
		p.Y = r.tpm2b(maxECCParam)
	case AlgKeyedHash:
		if scheme := r.u16(); scheme != AlgNull && r.err == nil {
			// TPMS_SCHEME_HMAC is {hashAlg}; TPMS_SCHEME_XOR is {hashAlg, kdf}.
			_ = r.u16()
			if scheme == 0x000A { // TPM_ALG_XOR
				_ = r.u16()
			}
		}
		_ = r.tpm2b(maxDigest) // unique (TPM2B_DIGEST)
	default:
		return Public{}, fmt.Errorf("tpm2: unsupported public area type 0x%04X", p.Type)
	}
	if err := r.end(); err != nil {
		return Public{}, err
	}
	p.raw = append([]byte(nil), b...)
	p.AuthPolicy = append([]byte{}, p.AuthPolicy...)
	p.X = append([]byte{}, p.X...)
	p.Y = append([]byte{}, p.Y...)
	return p, nil
}

// Private is a TPM2B_PRIVATE payload: an opaque blob, encrypted by the TPM
// under its parent, that is only meaningful to the TPM that made it.
type Private []byte

// srkTemplate is the TPMT_PUBLIC for coffer's primary storage key: ECC
// NIST P-256, AES-128-CFB, restricted decrypt, noDA, empty auth policy and
// empty unique. It is the template the real Windows TPM accepted in the
// Task 1 probe (testdata/golden.txt).
func srkTemplate() []byte {
	var t buf
	t.u16(AlgECC)
	t.u16(AlgSHA256)
	t.u32(objFixedTPM | objFixedParent | objSensitiveDataOrigin | objUserWithAuth | objNoDA | objRestricted | objDecrypt)
	t.u16(0) // authPolicy
	t.u16(AlgAES)
	t.u16(128)
	t.u16(AlgCFB)
	t.u16(AlgNull) // scheme
	t.u16(ECCNistP256)
	t.u16(AlgNull) // kdf
	t.u16(0)       // unique.x
	t.u16(0)       // unique.y
	return t
}

// sealedTemplate is a KEYEDHASH data object (sealed blob): fixedTPM,
// fixedParent, userWithAuth, no policy. With noDA the object is outside
// dictionary-attack protection (wrong auth returns TPM_RC_BAD_AUTH and never
// counts toward lockout); without it, wrong auth returns TPM_RC_AUTH_FAIL
// and counts toward the chip-wide lockout.
func sealedTemplate(noDA bool) []byte { return sealedPolicyTemplate(noDA, nil) }

// sealedPolicyTemplate is sealedTemplate with an authPolicy digest (the
// object then also accepts a policy session satisfying it).
func sealedPolicyTemplate(noDA bool, policy []byte) []byte {
	attrs := uint32(objFixedTPM | objFixedParent | objUserWithAuth)
	if noDA {
		attrs |= objNoDA
	}
	var t buf
	t.u16(AlgKeyedHash)
	t.u16(AlgSHA256)
	t.u32(attrs)
	t.tpm2b(policy) // authPolicy
	t.u16(AlgNull)  // scheme
	t.u16(0)        // unique
	return t
}

// createParams marshals the parameters shared by TPM2_CreatePrimary and
// TPM2_Create: inSensitive (TPM2B_SENSITIVE_CREATE{userAuth, data}),
// inPublic, outsideInfo (empty), creationPCR (empty selection). It is
// built in one buffer of its final size: userAuth and data are secrets,
// and a growing buffer would leave cleartext copies in the arrays it
// outgrew (audit D-06). The caller clears the result.
func createParams(userAuth, data, template []byte) []byte {
	inner := 2 + len(userAuth) + 2 + len(data)
	b := make(buf, 0, 2+inner+2+len(template)+2+4)
	b.u16(uint16(inner))
	b.tpm2b(userAuth)
	b.tpm2b(data)
	b.tpm2b(template)
	b.u16(0)
	b.u32(0)
	return b
}

// TPMA_NV bits (Part 2 §13.4).
const (
	NVAuthWrite   uint32 = 1 << 2
	NVTypeCounter uint32 = 0x1 << 4 // TPM_NT_COUNTER in bits 7:4
	NVAuthRead    uint32 = 1 << 18
	NVNoDA        uint32 = 1 << 25
	NVWritten     uint32 = 1 << 29
)

// NVPublic is TPMS_NV_PUBLIC.
type NVPublic struct {
	Index      Handle
	NameAlg    uint16
	Attributes uint32
	AuthPolicy []byte
	DataSize   uint16
}

// CounterPublic is coffer's NV counter template at idx: a TPM_NT_COUNTER
// index of 8 bytes, SHA-256 name, AUTHWRITE|AUTHREAD with an empty
// authValue, NO_DA, no policy. These are the attributes the Task 1 probe
// used.
func CounterPublic(idx Handle) NVPublic {
	return NVPublic{
		Index:      idx,
		NameAlg:    AlgSHA256,
		Attributes: NVTypeCounter | NVAuthRead | NVAuthWrite | NVNoDA,
		DataSize:   8,
	}
}

// Written reports TPMA_NV_WRITTEN: for a counter, whether it has been
// incremented at least once (NV_Read fails with NV_UNINITIALIZED before).
func (p NVPublic) Written() bool { return p.Attributes&NVWritten != 0 }

// Equal compares every field.
func (p NVPublic) Equal(q NVPublic) bool {
	return p.Index == q.Index && p.NameAlg == q.NameAlg && p.Attributes == q.Attributes &&
		string(p.AuthPolicy) == string(q.AuthPolicy) && p.DataSize == q.DataSize
}

// MatchesTemplate compares every field except TPMA_NV_WRITTEN, which the
// TPM sets on first write.
func (p NVPublic) MatchesTemplate(tmpl NVPublic) bool {
	a, b := p, tmpl
	a.Attributes &^= NVWritten
	b.Attributes &^= NVWritten
	return a.Equal(b)
}

func (p NVPublic) marshal() []byte {
	var b buf
	b.u32(uint32(p.Index))
	b.u16(p.NameAlg)
	b.u32(p.Attributes)
	b.tpm2b(p.AuthPolicy)
	b.u16(p.DataSize)
	return b
}

// Name is the NV index name: nameAlg || H(TPMS_NV_PUBLIC) (Part 1 §16).
// Only SHA-256 is supported; nil otherwise.
func (p NVPublic) Name() []byte {
	if p.NameAlg != AlgSHA256 {
		return nil
	}
	h := sha256.Sum256(p.marshal())
	return append([]byte{byte(AlgSHA256 >> 8), byte(AlgSHA256)}, h[:]...)
}

func parseNVPublic(b []byte) (NVPublic, error) {
	r := reader{p: b}
	var p NVPublic
	p.Index = Handle(r.u32())
	p.NameAlg = r.u16()
	p.Attributes = r.u32()
	pol := r.tpm2b(maxDigest)
	p.DataSize = r.u16()
	if err := r.end(); err != nil {
		return NVPublic{}, err
	}
	p.AuthPolicy = append([]byte{}, pol...)
	return p, nil
}
