package agent

import "encoding/binary"

// Presence PIN bounds (`coffer device pin`).
const (
	MinPINLen = 6
	MaxPINLen = 64
)

// encodePair packs two secrets into one request Secret: 2-byte
// big-endian length of a, a, b. Used by device-pin (passphrase, PIN) and
// passwd (current passphrase, new passphrase).
func encodePair(a, b []byte) []byte {
	out := make([]byte, 0, 2+len(a)+len(b))
	out = binary.BigEndian.AppendUint16(out, uint16(len(a)))
	out = append(out, a...)
	return append(out, b...)
}

// decodePair splits a Secret made by encodePair (slices of sec; not
// copies).
func decodePair(sec []byte) (a, b []byte, ok bool) {
	if len(sec) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(sec))
	if len(sec) < 2+n || n > 0xFFFF {
		return nil, nil, false
	}
	return sec[2 : 2+n], sec[2+n:], true
}
