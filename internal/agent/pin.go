package agent

import "encoding/binary"

// Presence PIN bounds (`coffer device pin`).
const (
	MinPINLen = 6
	MaxPINLen = 64
)

// encodePIN packs the device-pin request's Secret: 2-byte big-endian
// length of pass, pass, pin.
func encodePIN(pass, pin []byte) []byte {
	b := make([]byte, 0, 2+len(pass)+len(pin))
	b = binary.BigEndian.AppendUint16(b, uint16(len(pass)))
	b = append(b, pass...)
	return append(b, pin...)
}

// decodePIN splits a device-pin Secret (slices of sec; not copies).
func decodePIN(sec []byte) (pass, pin []byte, ok bool) {
	if len(sec) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(sec))
	if len(sec) < 2+n || n > 0xFFFF {
		return nil, nil, false
	}
	return sec[2 : 2+n], sec[2+n:], true
}
