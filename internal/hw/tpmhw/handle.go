package tpmhw

import (
	"encoding/binary"
	"errors"
	"fmt"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// ErrBadHandle: a device-slot handle or PIN file is not one coffer wrote.
// Handles come from the unauthenticated vault header, so this is also what
// a tampered header gives.
var ErrBadHandle = errors.New("tpmhw: malformed TPM object handle")

// Handle format, version 1 (all lengths big-endian uint16):
//
//	version(1) = 1
//	len | srkName  the SHA-256 name of the primary the object was created
//	               under (34 bytes): a different primary means the TPM was
//	               cleared, reported as ErrHardwareGone before any Load
//	len | private  TPM2B_PRIVATE payload, 1..maxBlob bytes
//	len | public   TPMT_PUBLIC, 1..maxBlob bytes, exactly coffer's sealed
//	               template (see checkSealedPublic)
//
// Nothing may follow; the whole handle is at most hw.MaxHandleLen bytes.
const (
	handleVersion = 1
	maxBlob       = 1024 // tpm2's TPM2B_PRIVATE / TPM2B_PUBLIC payload limit
	srkNameLen    = 2 + 32
)

// TPMA_OBJECT bits of coffer's sealed objects (TCG Part 2 §8.3), as
// tpm2.CreateSealed sets them.
const (
	attrFixedTPM     = 1 << 1
	attrFixedParent  = 1 << 4
	attrUserWithAuth = 1 << 6
	attrNoDA         = 1 << 10

	sealedAttrs = attrFixedTPM | attrFixedParent | attrUserWithAuth
)

type sealedHandle struct {
	srkName []byte
	priv    tpm2.Private
	pub     tpm2.Public
}

func encodeHandle(h sealedHandle) []byte {
	pub := h.pub.Bytes()
	b := make([]byte, 0, 1+6+len(h.srkName)+len(h.priv)+len(pub))
	b = append(b, handleVersion)
	for _, f := range [][]byte{h.srkName, h.priv, pub} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	return b
}

func badHandle(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBadHandle}, args...)...)
}

// parseHandle strictly decodes a handle. noDA says which sealed template
// the object must have: a backend built noDA accepts only noDA objects and
// a DA-protected one only DA-protected objects.
func parseHandle(b []byte, noDA bool) (sealedHandle, error) {
	if len(b) > hw.MaxHandleLen {
		return sealedHandle{}, badHandle("%d bytes (limit %d)", len(b), hw.MaxHandleLen)
	}
	if len(b) < 1 || b[0] != handleVersion {
		return sealedHandle{}, badHandle("unknown version")
	}
	rest := b[1:]
	field := func(min, max int) ([]byte, error) {
		if len(rest) < 2 {
			return nil, badHandle("truncated")
		}
		n := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		if n > len(rest) {
			return nil, badHandle("field overruns the handle")
		}
		if n < min || n > max {
			return nil, badHandle("field of %d bytes (want %d..%d)", n, min, max)
		}
		f := append([]byte(nil), rest[:n]...)
		rest = rest[n:]
		return f, nil
	}
	srk, err := field(srkNameLen, srkNameLen)
	if err != nil {
		return sealedHandle{}, err
	}
	if srk[0] != byte(tpm2.AlgSHA256>>8) || srk[1] != byte(tpm2.AlgSHA256) {
		return sealedHandle{}, badHandle("primary name is not a SHA-256 name")
	}
	priv, err := field(1, maxBlob)
	if err != nil {
		return sealedHandle{}, err
	}
	pubBytes, err := field(1, maxBlob)
	if err != nil {
		return sealedHandle{}, err
	}
	if len(rest) != 0 {
		return sealedHandle{}, badHandle("%d trailing bytes", len(rest))
	}
	pub, err := tpm2.ParsePublic(pubBytes)
	if err != nil {
		return sealedHandle{}, badHandle("public area: %v", err)
	}
	if err := checkSealedPublic(pub, noDA); err != nil {
		return sealedHandle{}, err
	}
	return sealedHandle{srkName: srk, priv: tpm2.Private(priv), pub: pub}, nil
}

// checkSealedPublic requires coffer's sealed-object template: KEYEDHASH,
// SHA-256 name, no auth policy, attributes fixedTPM|fixedParent|
// userWithAuth plus noDA exactly when noDA.
func checkSealedPublic(pub tpm2.Public, noDA bool) error {
	want := uint32(sealedAttrs)
	if noDA {
		want |= attrNoDA
	}
	switch {
	case pub.Type != tpm2.AlgKeyedHash:
		return badHandle("object type 0x%04X is not a sealed data object", pub.Type)
	case pub.NameAlg != tpm2.AlgSHA256:
		return badHandle("object nameAlg 0x%04X is not SHA-256", pub.NameAlg)
	case len(pub.AuthPolicy) != 0:
		return badHandle("object has an auth policy")
	case pub.Attributes != want:
		return badHandle("object attributes 0x%08X, want 0x%08X", pub.Attributes, want)
	}
	return nil
}
