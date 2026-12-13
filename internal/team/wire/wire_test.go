package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func sample() []byte {
	var e Enc
	e.U8(7)
	e.U16(0x1234)
	e.U32(0xdeadbeef)
	e.U64(0x0102030405060708)
	e.Bytes([]byte("hello"))
	e.String("world")
	e.Fixed([]byte{1, 2, 3, 4})
	return e.Out()
}

func decodeSample(d *Dec) {
	d.U8()
	d.U16()
	d.U32()
	d.U64()
	d.Bytes(64)
	d.String(64)
	d.Fixed(4)
}

func TestEncDecRoundTrip(t *testing.T) {
	b := sample()
	d := NewDec(b, 1024)
	if d.U8() != 7 || d.U16() != 0x1234 || d.U32() != 0xdeadbeef || d.U64() != 0x0102030405060708 {
		t.Fatal("integer mismatch")
	}
	if !bytes.Equal(d.Bytes(64), []byte("hello")) || d.String(64) != "world" || !bytes.Equal(d.Fixed(4), []byte{1, 2, 3, 4}) {
		t.Fatal("bytes mismatch")
	}
	if err := d.Done(); err != nil {
		t.Fatal(err)
	}
	// big-endian, u32 length prefix
	var e Enc
	e.U16(0x0102)
	e.Bytes([]byte{9})
	if !bytes.Equal(e.Out(), []byte{1, 2, 0, 0, 0, 1, 9}) {
		t.Fatalf("not canonical big-endian: %x", e.Out())
	}
}

func TestDecTrailing(t *testing.T) {
	d := NewDec(append(sample(), 0), 1024)
	decodeSample(d)
	if err := d.Done(); !errors.Is(err, ErrTrailing) {
		t.Fatalf("got %v", err)
	}
}

func TestDecTruncated(t *testing.T) {
	b := sample()
	for i := 0; i < len(b); i++ {
		d := NewDec(b[:i], 1024)
		decodeSample(d)
		if err := d.Done(); !errors.Is(err, ErrTruncated) {
			t.Fatalf("len %d: got %v", i, err)
		}
	}
}

func TestDecBytesCap(t *testing.T) {
	in := []byte{0x80, 0, 0, 0, 1, 2, 3}
	allocs := testing.AllocsPerRun(100, func() {
		d := NewDec(in, 1024)
		if d.Bytes(1024) != nil || !errors.Is(d.Done(), ErrTooLong) {
			t.Fatal("expected ErrTooLong")
		}
	})
	// NewDec itself allocates the Dec; the bytes read must not allocate more.
	if allocs > 1 {
		t.Fatalf("allocs = %v", allocs)
	}
	d := NewDec(in, 1024)
	d.String(1024)
	if !errors.Is(d.Done(), ErrTooLong) {
		t.Fatal("string cap")
	}
	if err := NewDec(make([]byte, 2000), 1024).Done(); !errors.Is(err, ErrTooLong) {
		t.Fatalf("input cap: %v", err)
	}
}

func TestDecStickyError(t *testing.T) {
	d := NewDec([]byte{1}, 16)
	d.U32()
	d.U8()
	if !errors.Is(d.Done(), ErrTruncated) {
		t.Fatal("first error must stick")
	}
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignVerify(t *testing.T) {
	pub, priv := newKey(t)
	s := Sign(priv, "dom", []byte("body"))
	if s.Alg != AlgEd25519 || s.Signer != KeyID(pub) {
		t.Fatal("header")
	}
	if err := s.Verify(pub); err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i/8] ^= 1 << (i % 8)
		return c
	}
	for _, f := range []struct {
		name string
		get  func(Signed) []byte
		set  func(*Signed, []byte)
	}{
		{"body", func(s Signed) []byte { return s.Body }, func(s *Signed, b []byte) { s.Body = b }},
		{"domain", func(s Signed) []byte { return []byte(s.Domain) }, func(s *Signed, b []byte) { s.Domain = string(b) }},
		{"sig", func(s Signed) []byte { return s.Sig }, func(s *Signed, b []byte) { s.Sig = b }},
	} {
		for i := 0; i < len(f.get(s))*8; i++ {
			x := s
			f.set(&x, flip(f.get(s), i))
			if !errors.Is(x.Verify(pub), ErrBadSig) {
				t.Fatalf("%s bit %d", f.name, i)
			}
		}
	}
	short := s
	short.Sig = s.Sig[:10]
	if !errors.Is(short.Verify(pub), ErrBadSig) {
		t.Fatal("short sig")
	}
	pub2, _ := newKey(t)
	if !errors.Is(s.Verify(pub2), ErrBadSig) {
		t.Fatal("other key")
	}
	bad := s
	bad.Alg = 2
	if !errors.Is(bad.Verify(pub), ErrAlg) {
		t.Fatal("alg")
	}
	if !errors.Is(s.Verify(ed25519.PublicKey{1}), ErrBadSig) {
		t.Fatal("bad pub length")
	}
}

func TestSignedDomainSeparation(t *testing.T) {
	pub, priv := newKey(t)
	// length-prefixed domain: moving a byte between domain and body must not verify
	s1 := Sign(priv, "ab", []byte("c"))
	s1.Domain, s1.Body = "a", []byte("bc")
	if !errors.Is(s1.Verify(pub), ErrBadSig) {
		t.Fatal("domain/body boundary ambiguity")
	}
}

func TestSignedMarshalRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	s := Sign(priv, "dom", []byte("body"))
	got, err := UnmarshalSigned(s.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(pub); err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalSigned(append(s.Marshal(), 0)); !errors.Is(err, ErrTrailing) {
		t.Fatalf("trailing: %v", err)
	}
	m := s.Marshal()
	for i := 0; i < len(m); i++ {
		if _, err := UnmarshalSigned(m[:i]); err == nil {
			t.Fatalf("truncation %d accepted", i)
		}
	}
}

func TestDecFail(t *testing.T) {
	d := NewDec([]byte{1, 2}, 16)
	d.Fail(ErrTooLong)
	if d.U8() != 0 || !errors.Is(d.Done(), ErrTooLong) {
		t.Fatal("Fail must stop decoding and be reported by Done")
	}
	d = NewDec([]byte{1}, 16)
	d.U32()
	d.Fail(ErrTooLong)
	if !errors.Is(d.Done(), ErrTruncated) {
		t.Fatal("Fail must not replace an earlier error")
	}
}
