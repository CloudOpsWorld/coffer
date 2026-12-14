// Package wire is the canonical binary encoding for all signed team content.
//
// Integers are big-endian and fixed width; byte strings carry a u32 length
// prefix. There is exactly one encoding per value, the decoder refuses
// truncation, trailing bytes and over-cap lengths (before allocating), and no
// input can make it panic.
package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var (
	ErrTruncated = errors.New("wire: truncated input")
	ErrTrailing  = errors.New("wire: trailing bytes")
	ErrTooLong   = errors.New("wire: length exceeds cap")
	ErrBadSig    = errors.New("wire: bad signature")
	ErrAlg       = errors.New("wire: unsupported signature algorithm")
)

// Enc builds a canonical encoding.
type Enc struct{ b []byte }

func (e *Enc) U8(v uint8)   { e.b = append(e.b, v) }
func (e *Enc) U16(v uint16) { e.b = binary.BigEndian.AppendUint16(e.b, v) }
func (e *Enc) U32(v uint32) { e.b = binary.BigEndian.AppendUint32(e.b, v) }
func (e *Enc) U64(v uint64) { e.b = binary.BigEndian.AppendUint64(e.b, v) }

// Bytes writes a u32 length prefix then b. It panics if len(b) exceeds
// the u32 range (a programmer error, never reachable from decoded input).
func (e *Enc) Bytes(b []byte) {
	if uint64(len(b)) > 0xffffffff {
		panic("wire: byte string too long")
	}
	e.U32(uint32(len(b)))
	e.b = append(e.b, b...)
}

func (e *Enc) String(s string) { e.Bytes([]byte(s)) }

// Fixed writes b with no length prefix; the reader must know the length.
func (e *Enc) Fixed(b []byte) { e.b = append(e.b, b...) }

func (e *Enc) Out() []byte { return e.b }

// Dec reads a canonical encoding. The first error is recorded and every later
// read returns a zero value.
type Dec struct {
	b   []byte
	err error
}

// NewDec returns a decoder over b. Input longer than maxBytes is refused with
// ErrTooLong.
func NewDec(b []byte, maxBytes int) *Dec {
	d := &Dec{b: b}
	if len(b) > maxBytes {
		d.err = ErrTooLong
		d.b = nil
	}
	return d
}

func (d *Dec) take(n int) []byte {
	if d.err != nil {
		return nil
	}
	if n < 0 || n > len(d.b) {
		d.err = ErrTruncated
		d.b = nil
		return nil
	}
	p := d.b[:n:n]
	d.b = d.b[n:]
	return p
}

func (d *Dec) U8() uint8 {
	if p := d.take(1); p != nil {
		return p[0]
	}
	return 0
}

func (d *Dec) U16() uint16 {
	if p := d.take(2); p != nil {
		return binary.BigEndian.Uint16(p)
	}
	return 0
}

func (d *Dec) U32() uint32 {
	if p := d.take(4); p != nil {
		return binary.BigEndian.Uint32(p)
	}
	return 0
}

func (d *Dec) U64() uint64 {
	if p := d.take(8); p != nil {
		return binary.BigEndian.Uint64(p)
	}
	return 0
}

// Bytes reads a length-prefixed byte string of at most max bytes. The length
// is checked against max and the remaining input before anything is allocated.
func (d *Dec) Bytes(max int) []byte {
	n := d.U32()
	if d.err != nil {
		return nil
	}
	if uint64(n) > uint64(max) {
		d.err = ErrTooLong
		d.b = nil
		return nil
	}
	return bytes.Clone(d.take(int(n)))
}

func (d *Dec) String(max int) string { return string(d.Bytes(max)) }

// Fixed reads exactly n bytes.
func (d *Dec) Fixed(n int) []byte { return bytes.Clone(d.take(n)) }

// Fail records err as the decoder's error unless one is already recorded;
// every later read then returns a zero value. Callers use it for checks the
// decoder cannot see, such as a count over its cap.
func (d *Dec) Fail(err error) {
	if d.err == nil {
		d.err = err
		d.b = nil
	}
}

// Err reports the first error recorded so far (nil if none). Count loops
// check it to stop at the first failure instead of running to a hostile
// count.
func (d *Dec) Err() error { return d.err }

// Done reports the first error, or ErrTrailing if input remains.
func (d *Dec) Done() error {
	if d.err != nil {
		return d.err
	}
	if len(d.b) != 0 {
		return ErrTrailing
	}
	return nil
}
