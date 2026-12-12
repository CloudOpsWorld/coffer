package tpmhw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// sealedPublicBytes is a TPMT_PUBLIC of the shape coffer's sealed objects
// have (KEYEDHASH, SHA-256, no policy, NULL scheme, 32-byte unique).
func sealedPublicBytes(attrs uint32, policy []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, tpm2.AlgKeyedHash)
	b = binary.BigEndian.AppendUint16(b, tpm2.AlgSHA256)
	b = binary.BigEndian.AppendUint32(b, attrs)
	b = binary.BigEndian.AppendUint16(b, uint16(len(policy)))
	b = append(b, policy...)
	b = binary.BigEndian.AppendUint16(b, tpm2.AlgNull)
	b = binary.BigEndian.AppendUint16(b, 32)
	return append(b, bytes.Repeat([]byte{0x5A}, 32)...)
}

func testSRKName() []byte {
	return append([]byte{0x00, 0x0B}, bytes.Repeat([]byte{0x11}, 32)...)
}

func validHandle(t testing.TB, noDA bool) []byte {
	t.Helper()
	attrs := uint32(sealedAttrs)
	if noDA {
		attrs |= attrNoDA
	}
	pub, err := tpm2.ParsePublic(sealedPublicBytes(attrs, nil))
	if err != nil {
		t.Fatal(err)
	}
	return encodeHandle(sealedHandle{srkName: testSRKName(), priv: bytes.Repeat([]byte{0x22}, 126), pub: pub})
}

func TestHandleRoundTrip(t *testing.T) {
	for _, noDA := range []bool{false, true} {
		b := validHandle(t, noDA)
		if b[0] != handleVersion {
			t.Fatalf("version byte %d", b[0])
		}
		h, err := parseHandle(b, noDA)
		if err != nil {
			t.Fatalf("noDA=%v: %v", noDA, err)
		}
		if !bytes.Equal(h.srkName, testSRKName()) || len(h.priv) != 126 || h.pub.Type != tpm2.AlgKeyedHash {
			t.Fatalf("decoded %+v", h)
		}
		if !bytes.Equal(encodeHandle(h), b) {
			t.Fatal("re-encoding differs")
		}
		// A handle for the other DA mode is refused: a DA-protected
		// backend never loads a noDA object and vice versa.
		if _, err := parseHandle(b, !noDA); !errors.Is(err, ErrBadHandle) {
			t.Fatalf("noDA=%v parsed as %v: %v", noDA, !noDA, err)
		}
	}
}

// garbageHandles are malformed handles; each must give ErrBadHandle. They
// are also the fuzz seed corpus.
func garbageHandles(t testing.TB) map[string][]byte {
	good := validHandle(t, false)
	trunc := func(n int) []byte { return append([]byte(nil), good[:n]...) }
	withByte := func(i int, v byte) []byte {
		b := append([]byte(nil), good...)
		b[i] = v
		return b
	}
	mk := func(srk, priv, pub []byte) []byte {
		var b []byte
		b = append(b, handleVersion)
		for _, f := range [][]byte{srk, priv, pub} {
			b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
			b = append(b, f...)
		}
		return b
	}
	priv := bytes.Repeat([]byte{1}, 64)
	return map[string][]byte{
		"nil":            nil,
		"empty":          {},
		"version only":   {handleVersion},
		"version 0":      withByte(0, 0),
		"version 2":      withByte(0, 2),
		"truncated hdr":  trunc(2),
		"truncated srk":  trunc(10),
		"truncated priv": trunc(40),
		"truncated pub":  trunc(len(good) - 1),
		"trailing byte":  append(append([]byte(nil), good...), 0),
		"length overrun": withByte(2, 0xFF),
		"oversize":       make([]byte, hw.MaxHandleLen+1),
		"srk name sha1":  mk(append([]byte{0x00, 0x04}, make([]byte, 20)...), priv, sealedPublicBytes(sealedAttrs, nil)),
		"srk name short": mk([]byte{0x00, 0x0B, 1}, priv, sealedPublicBytes(sealedAttrs, nil)),
		"empty private":  mk(testSRKName(), nil, sealedPublicBytes(sealedAttrs, nil)),
		"huge private":   mk(testSRKName(), make([]byte, maxBlob+1), sealedPublicBytes(sealedAttrs, nil)),
		"empty public":   mk(testSRKName(), priv, nil),
		"public garbage": mk(testSRKName(), priv, []byte{0xDE, 0xAD, 0xBE, 0xEF}),
		"public policy":  mk(testSRKName(), priv, sealedPublicBytes(sealedAttrs, bytes.Repeat([]byte{7}, 32))),
		"public attrs":   mk(testSRKName(), priv, sealedPublicBytes(sealedAttrs|1<<5, nil)),
		"public noDA":    mk(testSRKName(), priv, sealedPublicBytes(sealedAttrs|attrNoDA, nil)),
	}
}

func TestHandleParsingRejectsGarbage(t *testing.T) {
	for name, b := range garbageHandles(t) {
		if _, err := parseHandle(b, false); !errors.Is(err, ErrBadHandle) {
			t.Errorf("%s: got %v, want ErrBadHandle", name, err)
		}
	}
}

func FuzzParseHandle(f *testing.F) {
	f.Add(validHandle(f, false))
	f.Add(validHandle(f, true))
	for _, b := range garbageHandles(f) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, noDA := range []bool{false, true} {
			h, err := parseHandle(b, noDA)
			if err != nil {
				if !errors.Is(err, ErrBadHandle) {
					t.Fatalf("error %v does not wrap ErrBadHandle", err)
				}
				continue
			}
			// Anything accepted re-encodes to exactly the input.
			if !bytes.Equal(encodeHandle(h), b) {
				t.Fatal("accepted handle does not re-encode to its input")
			}
		}
	})
}
