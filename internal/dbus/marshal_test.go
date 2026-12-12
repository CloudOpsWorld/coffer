package dbus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// Golden messages captured from a real bus (dbus-daemon, systemd 259,
// Ubuntu 26.04 in WSL) with `busctl --user capture` while running
//
//	busctl --user call org.freedesktop.DBus /org/example/Obj \
//	    org.example.Iface Method 'ssa{sv}' a bc 1 k u 7
//
// They are the bytes the daemon forwarded, so each carries the SENDER
// field (7) the daemon appended. Header field order is free in the spec;
// busctl (sd-bus) wrote path, member, interface, destination, signature.
const (
	// The method call: flags 0x04 (allow interactive authorization),
	// serial 2, body "a", "bc", {"k": <uint32 7>}.
	goldenCall = "6c01040128000000020000008d00000001016f00100000002f6f72672f6578616d706c652f4f626a000000000000000003017300060000004d6574686f64000002017300110000006f72672e6578616d706c652e49666163650000000000000006017300140000006f72672e667265656465736b746f702e444275730000000008016700077373617b73767d0000000007017300040000003a312e3200000000010000006100000002000000626300001000000000000000010000006b0001750000000007000000"
	// The daemon's reply to Hello (method return, body ":1.2").
	goldenHelloReply = "6c02010109000000010000003d00000006017300040000003a312e32000000000501750001000000080167000173000007017300140000006f72672e667265656465736b746f702e4442757300000000040000003a312e3200"
	// The daemon's error reply to the call above.
	goldenError = "6c0301013c000000030000007500000006017300040000003a312e3200000000040173002b0000006f72672e667265656465736b746f702e444275732e4572726f722e556e6b6e6f776e496e7465726661636500000000000501750002000000080167000173000007017300140000006f72672e667265656465736b746f702e4442757300000000370000006f72672e667265656465736b746f702e4442757320646f6573206e6f7420756e6465727374616e64206d657373616765204d6574686f6400"
	// A NameOwnerChanged signal (body "org.freedesktop.systemd1", "", ":1.1").
	goldenSignal = "6c04010131000000060000008900000001016f00150000002f6f72672f667265656465736b746f702f4442757300000002017300140000006f72672e667265656465736b746f702e444275730000000003017300100000004e616d654f776e65724368616e676564000000000000000007017300140000006f72672e667265656465736b746f702e444275730000000008016700037373730000000000000000180000006f72672e667265656465736b746f702e73797374656d6431000000000000000000000000040000003a312e3100"
)

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMarshalGolden(t *testing.T) {
	raw := unhexT(t, goldenCall)

	// 1. Decode the capture.
	m, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != TypeMethodCall || m.Flags != FlagAllowInteractiveAuth || m.Serial != 2 {
		t.Fatalf("type %d flags %d serial %d", m.Type, m.Flags, m.Serial)
	}
	if m.Path() != "/org/example/Obj" || m.Member() != "Method" || m.Interface() != "org.example.Iface" ||
		m.Destination() != "org.freedesktop.DBus" || m.Signature() != "ssa{sv}" || m.Sender() != ":1.2" {
		t.Fatalf("header %+v", m.Fields)
	}
	wantBody := []any{"a", "bc", map[string]Variant{"k": {Sig: "u", Value: uint32(7)}}}
	if !reflect.DeepEqual(m.Body, wantBody) {
		t.Fatalf("body %#v", m.Body)
	}

	// 2. Re-encode: byte-identical (field order is kept).
	again, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, raw) {
		t.Fatalf("re-encoded\n%x\nwant\n%x", again, raw)
	}

	// 3. Build from scratch.
	b, err := NewMethodCall("org.freedesktop.DBus", "/org/example/Obj", "org.example.Iface", "Method",
		"a", "bc", map[string]Variant{"k": {Sig: "u", Value: uint32(7)}})
	if err != nil {
		t.Fatal(err)
	}
	b.Serial, b.Flags = 2, FlagAllowInteractiveAuth
	b.SetField(FieldSender, ":1.2") // appended by the daemon in the capture
	built, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(built, raw) {
		t.Fatalf("built\n%x\nwant\n%x", built, raw)
	}

	// The a{sv} array length excludes the padding before the first entry:
	// at body offset 16 the length is 16, then 4 zero pad bytes.
	body := raw[len(raw)-40:]
	if binary.LittleEndian.Uint32(body[16:]) != 16 || !bytes.Equal(body[20:24], []byte{0, 0, 0, 0}) {
		t.Fatalf("a{sv} length/padding: % x", body[16:24])
	}
}

func TestUnmarshalGoldenReplies(t *testing.T) {
	m, err := Unmarshal(unhexT(t, goldenHelloReply))
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != TypeMethodReturn || m.ReplySerial() != 1 || m.Sender() != BusName || !reflect.DeepEqual(m.Body, []any{":1.2"}) {
		t.Fatalf("%+v", m)
	}
	m, err = Unmarshal(unhexT(t, goldenError))
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != TypeError || m.ErrorName() != "org.freedesktop.DBus.Error.UnknownInterface" || m.ReplySerial() != 2 ||
		!strings.Contains(m.Body[0].(string), "does not understand") {
		t.Fatalf("%+v", m)
	}
	m, err = Unmarshal(unhexT(t, goldenSignal))
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != TypeSignal || m.Member() != "NameOwnerChanged" || !reflect.DeepEqual(m.Body, []any{"org.freedesktop.systemd1", "", ":1.1"}) {
		t.Fatalf("%+v", m)
	}
	for _, g := range []string{goldenHelloReply, goldenError, goldenSignal} {
		raw := unhexT(t, g)
		m, _ := Unmarshal(raw)
		again, err := m.Marshal()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("re-encode: %v\n%x\n%x", err, again, raw)
		}
	}
}

// Big-endian messages decode too.
func TestUnmarshalBigEndian(t *testing.T) {
	// Hand-encode big-endian.
	var b []byte
	b = append(b, 'B', TypeSignal, 0, 1, 0, 0, 0, 11, 0, 0, 0, 7)
	fields := []byte{
		1, 1, 'o', 0, 0, 0, 0, 2, '/', 'a', 0, 0, 0, 0, 0, 0,
		2, 1, 's', 0, 0, 0, 0, 3, 'x', '.', 'y', 0, 0, 0, 0, 0,
		3, 1, 's', 0, 0, 0, 0, 1, 'Z', 0, 0, 0, 0, 0, 0, 0,
		8, 1, 'g', 0, 2, 'u', 's', 0,
	}
	b = append(b, 0, 0, 0, byte(len(fields)))
	b = append(b, fields...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	b = append(b, 0, 0, 0, 5, 0, 0, 0, 2, 'h', 'i', 0)
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Body, []any{uint32(5), "hi"}) || got.Member() != "Z" {
		t.Fatalf("%+v", got)
	}
}

// Every basic and container type round-trips.
func TestRoundTripTypes(t *testing.T) {
	args := []any{
		byte(1), true, int16(-2), uint16(3), int32(-4), uint32(5), int64(-6), uint64(7), 8.5,
		"s", ObjectPath("/o/p"), Signature("a{sv}"), Variant{Sig: "ai", Value: []any{int32(1), int32(2)}},
		[]byte{1, 2, 3}, []string{"x", "y"}, []ObjectPath{"/a", "/b"},
		map[string]Variant{"a": {Sig: "s", Value: "b"}, "c": {Sig: "(ub)", Value: []any{uint32(1), false}}},
	}
	m, err := NewMethodCall("org.x.Y", "/", "org.x.Y", "M", args...)
	if err != nil {
		t.Fatal(err)
	}
	m.Serial = 9
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Body, args) {
		t.Fatalf("got %#v\nwant %#v", got.Body, args)
	}
}

func TestSignatureRefusals(t *testing.T) {
	for _, s := range []string{"h", "ah", "z", "a", "(", "()", "a{vs}", "a{s}", "a{sss}", "{ss}",
		strings.Repeat("a", 33) + "y", strings.Repeat("(", 33) + "y" + strings.Repeat(")", 33),
		strings.Repeat("y", 256)} {
		if _, err := splitSignature(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("signature %q accepted", s)
		}
	}
	for _, s := range []string{"", "y", "a{sv}", "a(yv)", "aa{s(ua{sv})}", strings.Repeat("a", 32) + "y"} {
		if _, err := splitSignature(s); err != nil {
			t.Errorf("signature %q: %v", s, err)
		}
	}
}

// Lengths are checked before allocation: a header claiming more than the
// 128 MiB limit fails without reading (or allocating) the rest.
func TestMessageSizeLimit(t *testing.T) {
	hdr := func(bodyLen, fieldsLen uint32) []byte {
		b := []byte{'l', TypeSignal, 0, 1}
		b = binary.LittleEndian.AppendUint32(b, bodyLen)
		b = binary.LittleEndian.AppendUint32(b, 1)
		b = binary.LittleEndian.AppendUint32(b, fieldsLen)
		return b
	}
	for _, c := range []struct{ body, fields uint32 }{
		{MaxMessageLen, 0}, {0, MaxArrayLen + 1}, {0xffffffff, 0}, {MaxMessageLen - 8, 16},
	} {
		_, err := ReadMessage(bytes.NewReader(hdr(c.body, c.fields)))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("body %d fields %d: %v", c.body, c.fields, err)
		}
	}
	// Bad byte order and version.
	for _, b := range [][]byte{
		append([]byte{'x'}, hdr(0, 0)[1:]...),
		append(hdr(0, 0)[:3], append([]byte{2}, hdr(0, 0)[4:]...)...),
	} {
		if _, err := ReadMessage(bytes.NewReader(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%x: %v", b, err)
		}
	}
}

// Malformed messages are refused: each case corrupts the golden call.
func TestUnmarshalRefusesGarbage(t *testing.T) {
	raw := unhexT(t, goldenCall)
	mut := func(f func(b []byte) []byte) []byte {
		return f(append([]byte(nil), raw...))
	}
	cases := map[string][]byte{
		"serial 0":        mut(func(b []byte) []byte { copy(b[8:], []byte{0, 0, 0, 0}); return b }),
		"truncated":       raw[:len(raw)-1],
		"trailing":        mut(func(b []byte) []byte { b[4] += 8; return append(b, 0, 0, 0, 0, 0, 0, 0, 0) }),
		"nonzero padding": mut(func(b []byte) []byte { b[len(b)-40+6] = 1; return b }), // after "a\0"
		"string no NUL":   mut(func(b []byte) []byte { b[len(b)-40+5] = 'x'; return b }),
		"bad signature":   mut(func(b []byte) []byte { i := bytes.Index(b, []byte("ssa{sv}")); b[i] = 'h'; return b }),
		"bad path":        mut(func(b []byte) []byte { i := bytes.Index(b, []byte("/org/example")); b[i+5] = '/'; return b }),
		"array past end":  mut(func(b []byte) []byte { binary.LittleEndian.PutUint32(b[len(b)-40+16:], 1000); return b }),
		"invalid utf8":    mut(func(b []byte) []byte { b[len(b)-40+4] = 0xff; return b }),
		"huge string":     mut(func(b []byte) []byte { binary.LittleEndian.PutUint32(b[len(b)-40:], 0xfffffff0); return b }),
		"missing member":  mut(func(b []byte) []byte { i := bytes.Index(b, []byte{3, 1, 's'}); b[i] = 0x63; return b }),
		"unix fds field":  mut(func(b []byte) []byte { i := bytes.Index(b, []byte{7, 1, 's'}); b[i] = 9; return b }),
	}
	for name, b := range cases {
		if _, err := Unmarshal(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A boolean other than 0/1.
	m, _ := NewMethodCall("", "/", "", "M", true)
	m.Serial = 1
	b, _ := m.Marshal()
	b[len(b)-4] = 2
	if _, err := Unmarshal(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("bool 2: %v", err)
	}
}

// Unknown header field codes are ignored (spec), not refused.
func TestUnknownHeaderFieldIgnored(t *testing.T) {
	m, _ := NewMethodCall("", "/", "", "M")
	m.Fields = append(m.Fields, HeaderField{Code: 200, Value: Variant{Sig: "s", Value: "future"}})
	m.Serial = 1
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(b); err != nil {
		t.Fatal(err)
	}
}

func TestEncodeRefusals(t *testing.T) {
	if _, err := NewMethodCall("", "/", "", "M", struct{}{}); err == nil {
		t.Error("struct{} accepted")
	}
	if _, err := NewMethodCall("", "/", "", "M", "a\x00b"); err != nil {
		t.Fatal(err) // checked at Marshal time
	}
	m, _ := NewMethodCall("", "/", "", "M", "a\x00b")
	m.Serial = 1
	if _, err := m.Marshal(); err == nil {
		t.Error("NUL in string accepted")
	}
	if _, err := NewMethodCall("", "no-slash", "", "M"); err == nil {
		t.Error("bad path accepted")
	}
	if _, err := NewMethodCall("", "/", "noDots", "M"); err == nil {
		t.Error("bad interface accepted")
	}
	m, _ = NewMethodCall("", "/", "", "M", Variant{Sig: "h", Value: uint32(0)})
	m.Serial = 1
	if _, err := m.Marshal(); err == nil {
		t.Error("variant 'h' accepted")
	}
}

func TestAddressRefusesTCP(t *testing.T) {
	refused := []string{
		"tcp:host=localhost,port=1234",
		"nonce-tcp:host=localhost,port=1234,noncefile=/tmp/n",
		"unix:path=/run/user/1000/bus;tcp:host=127.0.0.1,port=1",
		"tcp:host=127.0.0.1,port=1;unix:path=/run/user/1000/bus",
		"unixexec:path=/bin/sh",
		"autolaunch:",
		"launchd:env=DBUS_LAUNCHD_SESSION_BUS_SOCKET",
		"unix:tmpdir=/tmp",
		"unix:runtime=yes",
		"unix:dir=/tmp",
		"unix:path=relative",
		"unix:path=/a%2",
		"unix:path=/a%zz",
		"unix:path=/a%00b",
		"unix:guid=0123",
		"",
	}
	for _, a := range refused {
		if p, err := parseAddress(a); !errors.Is(err, ErrAddress) {
			t.Errorf("%q: got %q, %v", a, p, err)
		}
	}
	accepted := map[string]string{
		"unix:path=/run/user/1000/bus":                       "/run/user/1000/bus",
		"unix:path=/run/user/1000/bus,guid=0123456789abcdef": "/run/user/1000/bus",
		"unix:abstract=/tmp/dbus-XYZ,guid=00":                "@/tmp/dbus-XYZ",
		"unix:path=/tmp/a%20b":                               "/tmp/a b",
		"unix:path=/run/a;unix:abstract=b":                   "/run/a",
	}
	for a, want := range accepted {
		if p, err := parseAddress(a); err != nil || p != want {
			t.Errorf("%q: got %q, %v (want %q)", a, p, err, want)
		}
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "tcp:host=localhost,port=1")
	if _, err := SessionBus(); !errors.Is(err, ErrAddress) {
		t.Errorf("SessionBus with tcp address: %v", err)
	}
}

func TestMatchRule(t *testing.T) {
	r, err := parseMatch("type='signal',sender=':1.5',interface='a.B',member='C',path='/x'")
	if err != nil {
		t.Fatal(err)
	}
	ok := &Signal{Sender: ":1.5", Interface: "a.B", Member: "C", Path: "/x"}
	if !r.matches(ok) {
		t.Fatal("no match")
	}
	for _, s := range []*Signal{
		{Sender: ":1.6", Interface: "a.B", Member: "C", Path: "/x"},
		{Sender: ":1.5", Interface: "a.D", Member: "C", Path: "/x"},
		{Sender: ":1.5", Interface: "a.B", Member: "E", Path: "/x"},
		{Sender: ":1.5", Interface: "a.B", Member: "C", Path: "/y"},
	} {
		if r.matches(s) {
			t.Errorf("matched %+v", s)
		}
	}
	r, err = parseMatch("type='signal',sender='org.freedesktop.DBus',arg0='org.freedesktop.login1'")
	if err != nil {
		t.Fatal(err)
	}
	if !r.matches(&Signal{Sender: BusName, Body: []any{"org.freedesktop.login1", "", ":1.3"}}) ||
		r.matches(&Signal{Sender: ":1.66", Body: []any{"org.freedesktop.login1"}}) ||
		r.matches(&Signal{Sender: BusName, Body: []any{"org.other"}}) || r.matches(&Signal{Sender: BusName}) {
		t.Fatal("arg0 / bus-driver sender filter")
	}
	for _, bad := range []string{"", "member='C'", "type='method_call'", "type='signal',arg1='x'",
		"type='signal',path='bad'", "type='signal',member='C", "type='signal' member='C'"} {
		if _, err := parseMatch(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAuthExternal(t *testing.T) {
	type rw struct {
		io.Reader
		io.Writer
	}
	out := &bytes.Buffer{}
	guid, err := authExternal(rw{strings.NewReader("OK 0123456789abcdef0123456789abcdef\r\n"), out}, 1000)
	if err != nil || guid != "0123456789abcdef0123456789abcdef" {
		t.Fatal(guid, err)
	}
	if got := out.String(); got != "\x00AUTH EXTERNAL 31303030\r\nBEGIN\r\n" {
		t.Fatalf("client sent %q", got)
	}
	for _, reply := range []string{"REJECTED EXTERNAL\r\n", "OK short\r\n", "OK 0123\n", "DATA\r\n",
		"OK " + strings.Repeat("0", 600) + "\r\n", "OK \x01\r\n", ""} {
		if _, err := authExternal(rw{strings.NewReader(reply), &bytes.Buffer{}}, 1000); !errors.Is(err, ErrAuth) {
			t.Errorf("%q: %v", reply, err)
		}
	}
	if _, err := authExternal(&bytes.Buffer{}, -1); !errors.Is(err, ErrAuth) {
		t.Error("uid -1 accepted")
	}
}

// FuzzUnmarshal: decoding never panics and accepted messages re-encode to
// something that decodes again.
func FuzzUnmarshal(f *testing.F) {
	for _, g := range []string{goldenCall, goldenHelloReply, goldenError, goldenSignal} {
		b, _ := hex.DecodeString(g)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Unmarshal(b)
		if err != nil || m.Type < TypeMethodCall || m.Type > TypeSignal {
			return
		}
		again, err := m.Marshal()
		if err != nil {
			t.Fatalf("accepted message does not re-encode: %v", err)
		}
		if _, err := Unmarshal(again); err != nil {
			t.Fatalf("re-encoded message does not decode: %v", err)
		}
	})
}

// readFrame skips (without allocating) a valid frame over its limit and
// leaves the stream at the next frame.
func TestReadFrameSkipsOverLimit(t *testing.T) {
	big, _ := NewSignal("/p", "a.B", "C", make([]byte, 4096))
	big.Serial = 1
	small, _ := NewSignal("/p", "a.B", "D", "x")
	small.Serial = 2
	b1, _ := big.Marshal()
	b2, _ := small.Marshal()
	r := bytes.NewReader(append(b1, b2...))
	if _, _, _, err := readFrame(r, 1024); err != errSkipped {
		t.Fatal(err)
	}
	buf, order, hl, err := readFrame(r, 1024)
	if err != nil {
		t.Fatal(err)
	}
	m, err := decodeMessage(buf, order, hl)
	if err != nil || m.Member() != "D" {
		t.Fatal(m, err)
	}
}

func TestValueBudget(t *testing.T) {
	for n, ok := range map[int]bool{maxValues - 100: true, maxValues + 10: false} {
		m, _ := NewMethodCall("", "/", "", "M", make([]string, n))
		m.Serial = 1
		b, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		_, err = Unmarshal(b)
		if (err == nil) != ok {
			t.Errorf("%d strings: %v", n, err)
		}
	}
}
