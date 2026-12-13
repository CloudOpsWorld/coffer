package agent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func TestPartsRoundTrip(t *testing.T) {
	ps := []Part{
		{Name: partLock, Value: []byte("lock pass")},
		{Name: partValuePrefix + "password", Value: []byte("hunter2")},
		{Name: partValuePrefix + "empty", Value: []byte{}},
		{Name: partValuePrefix + "bin", Value: []byte{0, 1, 2, 0xff}},
		{Name: strings.Repeat("n", 80), Value: bytes.Repeat([]byte("v"), 70000)},
	}
	b := encodeParts(ps)
	m, ok := decodeParts(b)
	if !ok || len(m) != len(ps) {
		t.Fatalf("decode: ok %v, %d parts", ok, len(m))
	}
	for _, p := range ps {
		if v, ok := m[p.Name]; !ok || !bytes.Equal(v, p.Value) {
			t.Fatalf("part %q: %q %v", p.Name, v, ok)
		}
	}
	if m, ok := decodeParts(encodeParts(nil)); !ok || len(m) != 0 {
		t.Fatalf("no parts: %v %v", m, ok)
	}
	// Values alias the input (so wiping the request wipes them).
	m, _ = decodeParts(b)
	clear(b)
	if v := m[partLock]; !bytes.Equal(v, make([]byte, len(v))) {
		t.Fatal("decoded value does not alias the input")
	}
}

func TestDecodePartsStrict(t *testing.T) {
	good := encodeParts([]Part{{Name: "a", Value: []byte("x")}})
	for name, b := range map[string][]byte{
		"empty":      {},
		"one byte":   {0},
		"trailing":   append(bytes.Clone(good), 0),
		"truncated":  good[:len(good)-1],
		"duplicate":  encodeParts([]Part{{Name: "a", Value: []byte("1")}, {Name: "a", Value: []byte("2")}}),
		"empty name": encodeParts([]Part{{Name: "", Value: []byte("1")}}),
		"long name":  encodeParts([]Part{{Name: strings.Repeat("n", 81), Value: []byte("1")}}),
		"count 301":  binary.BigEndian.AppendUint16(nil, 301),
		"count over": binary.BigEndian.AppendUint16(nil, 2), // says 2, has none
	} {
		if _, ok := decodeParts(b); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []Part
	for i := 0; i < 301; i++ {
		many = append(many, Part{Name: fmt.Sprintf("p%d", i)})
	}
	if _, ok := decodeParts(encodeParts(many)); ok {
		t.Error("301 parts accepted")
	}
	if _, ok := decodeParts(encodeParts(many[:300])); !ok {
		t.Error("300 parts refused")
	}
}

func FuzzDecodeParts(f *testing.F) {
	f.Add([]byte{})
	f.Add(encodeParts([]Part{{Name: "a", Value: []byte("1")}, {Name: "a", Value: []byte("2")}})) // duplicate
	good := encodeParts([]Part{{Name: "value.x", Value: []byte("abc")}})
	f.Add(good[:len(good)-2])                      // truncated length / value
	f.Add(binary.BigEndian.AppendUint16(nil, 301)) // count 301
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		m, ok := decodeParts(b)
		if !ok {
			return
		}
		if len(m) > maxParts {
			t.Fatalf("%d parts", len(m))
		}
		// A strict parser accepts only canonical encodings: re-encoding the
		// parts gives the same length (names are unique, order aside).
		n := 2
		for k, v := range m {
			if len(k) == 0 || len(k) > maxPartName {
				t.Fatalf("name %q", k)
			}
			n += 1 + len(k) + 4 + len(v)
		}
		if n != len(b) {
			t.Fatalf("accepted %d bytes for %d encoded", len(b), n)
		}
	})
}
