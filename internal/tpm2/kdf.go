package tpm2

import (
	"crypto"
	"crypto/hmac"
	"encoding/binary"
)

// KDFa is the TPM's SP 800-108 counter-mode KDF with HMAC (TCG TPM 2.0
// Part 1 §11.4.10.2):
//
//	K(i) = HMAC_hash(key, [i]_32 || label || 0x00 || contextU || contextV || [bits]_32)
//
// for i = 1, 2, ... until bits bits are produced. The label is sent with a
// terminating zero octet. When bits is not a multiple of 8 the unused high
// bits of the first octet are cleared (the result is a big-endian number of
// bits bits). It returns nil for bits <= 0. hash must be available (linked
// in); every caller here uses crypto.SHA256.
func KDFa(hash crypto.Hash, key []byte, label string, contextU, contextV []byte, bits int) []byte {
	if bits <= 0 {
		return nil
	}
	n := (bits + 7) / 8
	out := make([]byte, 0, n+hash.Size())
	for i := uint32(1); len(out) < n; i++ {
		m := hmac.New(hash.New, key)
		m.Write(binary.BigEndian.AppendUint32(nil, i))
		m.Write([]byte(label))
		m.Write([]byte{0})
		m.Write(contextU)
		m.Write(contextV)
		m.Write(binary.BigEndian.AppendUint32(nil, uint32(bits)))
		out = m.Sum(out)
	}
	return truncateBits(out, n, bits)
}

// KDFe is the TPM's SP 800-56A concatenation KDF (TCG TPM 2.0 Part 1
// §11.4.10.3), used to turn an ECDH shared x-coordinate into a key:
//
//	H(i) = hash([i]_32 || Z || label || 0x00 || partyUInfo || partyVInfo)
//
// for i = 1, 2, ... until bits bits are produced, masked like KDFa. It
// returns nil for bits <= 0.
func KDFe(hash crypto.Hash, z []byte, label string, partyU, partyV []byte, bits int) []byte {
	if bits <= 0 {
		return nil
	}
	n := (bits + 7) / 8
	out := make([]byte, 0, n+hash.Size())
	for i := uint32(1); len(out) < n; i++ {
		h := hash.New()
		h.Write(binary.BigEndian.AppendUint32(nil, i))
		h.Write(z)
		h.Write([]byte(label))
		h.Write([]byte{0})
		h.Write(partyU)
		h.Write(partyV)
		out = h.Sum(out)
	}
	return truncateBits(out, n, bits)
}

func truncateBits(out []byte, n, bits int) []byte {
	clear(out[n:])
	out = out[:n:n]
	if r := bits % 8; r != 0 {
		out[0] &= byte(1)<<r - 1
	}
	return out
}
