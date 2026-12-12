// Package dbus is a minimal, hand-written D-Bus client (spec §6.6, §9):
// the wire format, SASL EXTERNAL authentication and a connection over a
// Unix socket. It implements only what coffer needs (method calls, signal
// subscriptions) and refuses everything else: non-unix bus addresses,
// unix file descriptors, unknown type codes, and messages over the spec's
// 128 MiB limit. Reference: the D-Bus Specification, "Message Protocol".
package dbus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// Limits from the D-Bus specification.
const (
	MaxMessageLen   = 1 << 27 // 128 MiB: a whole message
	MaxArrayLen     = 1 << 26 // 64 MiB: one array's data
	MaxSignatureLen = 255
	maxArrayDepth   = 32
	maxStructDepth  = 32
	maxTotalDepth   = 64 // arrays + structs + variants
	// maxValues bounds the values decoded from one message (every basic
	// value, container and variant counts), so a message cannot expand
	// into far more Go heap than its size: a 1 MiB "av" would otherwise
	// decode into ~260k boxed variants. coffer's largest expected
	// messages (ListNames, logind GetAll, ListSessions) hold a few
	// hundred values.
	maxValues = 1 << 16
)

// Message types.
const (
	TypeMethodCall   byte = 1
	TypeMethodReturn byte = 2
	TypeError        byte = 3
	TypeSignal       byte = 4
)

// Message flags.
const (
	FlagNoReplyExpected      byte = 0x1
	FlagNoAutoStart          byte = 0x2
	FlagAllowInteractiveAuth byte = 0x4
	protocolVersion          byte = 1
	littleEndian, bigEndian       = 'l', 'B'
)

// Header field codes.
const (
	FieldPath        byte = 1
	FieldInterface   byte = 2
	FieldMember      byte = 3
	FieldErrorName   byte = 4
	FieldReplySerial byte = 5
	FieldDestination byte = 6
	FieldSender      byte = 7
	FieldSignature   byte = 8
	FieldUnixFDs     byte = 9
)

// fieldType is the signature each known header field must carry.
var fieldType = map[byte]string{
	FieldPath: "o", FieldInterface: "s", FieldMember: "s", FieldErrorName: "s",
	FieldReplySerial: "u", FieldDestination: "s", FieldSender: "s",
	FieldSignature: "g", FieldUnixFDs: "u",
}

// ObjectPath is a D-Bus object path ('o').
type ObjectPath string

// Signature is a D-Bus type signature ('g').
type Signature string

// Variant is a D-Bus variant ('v'): a value with its own signature.
type Variant struct {
	Sig   Signature
	Value any
}

// MakeVariant wraps v in a Variant whose signature is inferred from its Go
// type (see SignatureOf).
func MakeVariant(v any) (Variant, error) {
	s, err := SignatureOf(v)
	if err != nil {
		return Variant{}, err
	}
	return Variant{Sig: s, Value: v}, nil
}

// HeaderField is one entry of a message's header field array.
type HeaderField struct {
	Code  byte
	Value Variant
}

// Message is one D-Bus message. Fields keeps the wire order, so a decoded
// message re-encodes byte-identically.
type Message struct {
	Type   byte
	Flags  byte
	Serial uint32
	Fields []HeaderField
	Body   []any

	recvSeq uint64 // receive order on a Conn (see Signal.Seq)
}

// errSkipped: readFrame discarded a frame over its limit.
var errSkipped = errors.New("dbus: frame over the receive limit skipped")

// ErrInvalid wraps every wire-format violation.
var ErrInvalid = errors.New("dbus: invalid message")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// field returns the value of header field code, or nil.
func (m *Message) field(code byte) any {
	for _, f := range m.Fields {
		if f.Code == code {
			return f.Value.Value
		}
	}
	return nil
}

func (m *Message) str(code byte) string {
	s, _ := m.field(code).(string)
	return s
}

// Path, Interface, Member, ErrorName, Destination, Sender, Signature and
// ReplySerial return header fields ("" or 0 when absent).
func (m *Message) Path() ObjectPath {
	p, _ := m.field(FieldPath).(ObjectPath)
	return p
}
func (m *Message) Interface() string   { return m.str(FieldInterface) }
func (m *Message) Member() string      { return m.str(FieldMember) }
func (m *Message) ErrorName() string   { return m.str(FieldErrorName) }
func (m *Message) Destination() string { return m.str(FieldDestination) }
func (m *Message) Sender() string      { return m.str(FieldSender) }
func (m *Message) Signature() Signature {
	s, _ := m.field(FieldSignature).(Signature)
	return s
}
func (m *Message) ReplySerial() uint32 {
	u, _ := m.field(FieldReplySerial).(uint32)
	return u
}

// SetField sets header field code to v, replacing an existing entry in
// place or appending a new one.
func (m *Message) SetField(code byte, v any) {
	val := Variant{Sig: Signature(fieldType[code]), Value: v}
	for i := range m.Fields {
		if m.Fields[i].Code == code {
			m.Fields[i].Value = val
			return
		}
	}
	m.Fields = append(m.Fields, HeaderField{Code: code, Value: val})
}

// setBody stores args and their inferred signature (field omitted when
// there are no args).
func (m *Message) setBody(args []any) error {
	var sig strings.Builder
	for _, a := range args {
		s, err := SignatureOf(a)
		if err != nil {
			return err
		}
		sig.WriteString(string(s))
	}
	if sig.Len() > MaxSignatureLen {
		return invalid("body signature longer than %d", MaxSignatureLen)
	}
	m.Body = args
	if sig.Len() > 0 {
		m.SetField(FieldSignature, Signature(sig.String()))
	}
	return nil
}

// NewMethodCall builds a method call. Header fields are emitted in the
// order path, member, interface, destination, signature (the order sd-bus
// uses, which keeps TestMarshalGolden's capture comparable). dest and
// iface may be empty.
func NewMethodCall(dest string, path ObjectPath, iface, member string, args ...any) (*Message, error) {
	m := &Message{Type: TypeMethodCall}
	m.SetField(FieldPath, path)
	m.SetField(FieldMember, member)
	if iface != "" {
		m.SetField(FieldInterface, iface)
	}
	if dest != "" {
		m.SetField(FieldDestination, dest)
	}
	if err := m.setBody(args); err != nil {
		return nil, err
	}
	return m, m.validate()
}

// NewMethodReturn builds a reply to call.
func NewMethodReturn(call *Message, args ...any) (*Message, error) {
	m := &Message{Type: TypeMethodReturn, Flags: FlagNoReplyExpected}
	m.SetField(FieldReplySerial, call.Serial)
	if s := call.Sender(); s != "" {
		m.SetField(FieldDestination, s)
	}
	if err := m.setBody(args); err != nil {
		return nil, err
	}
	return m, m.validate()
}

// NewError builds an error reply to call; msg (if not empty) is its body.
func NewError(call *Message, name, msg string) (*Message, error) {
	m := &Message{Type: TypeError, Flags: FlagNoReplyExpected}
	m.SetField(FieldErrorName, name)
	m.SetField(FieldReplySerial, call.Serial)
	if s := call.Sender(); s != "" {
		m.SetField(FieldDestination, s)
	}
	var args []any
	if msg != "" {
		args = []any{msg}
	}
	if err := m.setBody(args); err != nil {
		return nil, err
	}
	return m, m.validate()
}

// NewSignal builds a signal.
func NewSignal(path ObjectPath, iface, member string, args ...any) (*Message, error) {
	m := &Message{Type: TypeSignal, Flags: FlagNoReplyExpected}
	m.SetField(FieldPath, path)
	m.SetField(FieldInterface, iface)
	m.SetField(FieldMember, member)
	if err := m.setBody(args); err != nil {
		return nil, err
	}
	return m, m.validate()
}

// validate checks the header against the spec: known fields carry their
// types (no duplicates), required fields per message type are present,
// names and paths are well-formed, and no unix fds are attached.
func (m *Message) validate() error {
	seen := map[byte]bool{}
	for _, f := range m.Fields {
		want, known := fieldType[f.Code]
		if !known {
			continue // unknown fields are ignored (spec)
		}
		if seen[f.Code] {
			return invalid("duplicate header field %d", f.Code)
		}
		seen[f.Code] = true
		if string(f.Value.Sig) != want {
			return invalid("header field %d has type %q, want %q", f.Code, f.Value.Sig, want)
		}
		var err error
		switch v := f.Value.Value.(type) {
		case ObjectPath:
			err = validPath(string(v))
		case Signature:
			_, err = splitSignature(string(v))
		case string:
			switch f.Code {
			case FieldInterface, FieldErrorName:
				err = validInterface(v)
			case FieldMember:
				err = validMember(v)
			case FieldDestination, FieldSender:
				err = validBusName(v)
			}
		case uint32:
			if f.Code == FieldUnixFDs && v != 0 {
				err = invalid("unix fds are not supported")
			}
		default:
			err = invalid("header field %d has Go type %T", f.Code, v)
		}
		if err != nil {
			return err
		}
	}
	need := map[byte][]byte{
		TypeMethodCall:   {FieldPath, FieldMember},
		TypeMethodReturn: {FieldReplySerial},
		TypeError:        {FieldErrorName, FieldReplySerial},
		TypeSignal:       {FieldPath, FieldInterface, FieldMember},
	}[m.Type]
	for _, c := range need {
		if !seen[c] {
			return invalid("message type %d lacks header field %d", m.Type, c)
		}
	}
	if seen[FieldReplySerial] && m.ReplySerial() == 0 {
		return invalid("reply serial 0")
	}
	if len(m.Body) > 0 && m.Signature() == "" {
		return invalid("body without a signature")
	}
	return nil
}

// Marshal encodes m (always little-endian). Its serial must be set.
func (m *Message) Marshal() ([]byte, error) {
	if m.Serial == 0 {
		return nil, invalid("serial 0")
	}
	if m.Type < TypeMethodCall || m.Type > TypeSignal {
		return nil, invalid("unknown message type %d", m.Type)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	body := &encoder{}
	types, err := splitSignature(string(m.Signature()))
	if err != nil {
		return nil, err
	}
	if len(types) != len(m.Body) {
		return nil, invalid("signature %q has %d types, body %d values", m.Signature(), len(types), len(m.Body))
	}
	for i, t := range types {
		if err := body.value(t, m.Body[i], 0, 0, 0); err != nil {
			return nil, err
		}
	}
	if len(body.b) > MaxMessageLen {
		return nil, invalid("body longer than %d", MaxMessageLen)
	}
	fields := make([]any, len(m.Fields))
	for i, f := range m.Fields {
		fields[i] = []any{f.Code, f.Value}
	}
	h := &encoder{}
	h.b = append(h.b, littleEndian, m.Type, m.Flags, protocolVersion)
	h.u32(uint32(len(body.b)))
	h.u32(m.Serial)
	if err := h.value("a(yv)", fields, 0, 0, 0); err != nil {
		return nil, err
	}
	h.align(8)
	if len(h.b)+len(body.b) > MaxMessageLen {
		return nil, invalid("message longer than %d", MaxMessageLen)
	}
	return append(h.b, body.b...), nil
}

// ReadMessage reads one message from r. Lengths are checked against the
// spec limits before anything is allocated, and the whole message is
// validated (types, alignment padding, UTF-8, names, required fields).
// Messages of an unknown type are returned as read; callers ignore them.
func ReadMessage(r io.Reader) (*Message, error) {
	buf, order, hdrLen, err := readFrame(r, MaxMessageLen)
	if err != nil {
		return nil, err
	}
	return decodeMessage(buf, order, hdrLen)
}

// readFrame reads one length-delimited message without decoding its
// contents. Its errors (I/O, byte order, version, lengths) leave the
// stream out of sync; a frame that later fails to decode does not.
// A valid frame longer than limit is read and discarded without being
// allocated or decoded; readFrame then returns errSkipped, after which
// the stream is still in sync.
func readFrame(r io.Reader, limit uint64) ([]byte, binary.ByteOrder, int, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, nil, 0, err
	}
	var order binary.ByteOrder
	switch fixed[0] {
	case littleEndian:
		order = binary.LittleEndian
	case bigEndian:
		order = binary.BigEndian
	default:
		return nil, nil, 0, invalid("byte order %#x", fixed[0])
	}
	if fixed[3] != protocolVersion {
		return nil, nil, 0, invalid("protocol version %d", fixed[3])
	}
	bodyLen := order.Uint32(fixed[4:])
	fieldsLen := order.Uint32(fixed[12:])
	if fieldsLen > MaxArrayLen {
		return nil, nil, 0, invalid("header fields length %d", fieldsLen)
	}
	if bodyLen > MaxMessageLen {
		return nil, nil, 0, invalid("body length %d", bodyLen)
	}
	hdrLen := (16 + uint64(fieldsLen) + 7) &^ 7
	total := hdrLen + uint64(bodyLen)
	if total > MaxMessageLen {
		return nil, nil, 0, invalid("message length %d exceeds %d", total, MaxMessageLen)
	}
	if total > limit {
		if _, err := io.CopyN(io.Discard, r, int64(total-16)); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, nil, 0, err
		}
		return nil, nil, 0, errSkipped
	}
	buf := make([]byte, total)
	copy(buf, fixed[:])
	if _, err := io.ReadFull(r, buf[16:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, nil, 0, err
	}
	return buf, order, int(hdrLen), nil
}

// Unmarshal decodes one complete message (exactly len(b) bytes).
func Unmarshal(b []byte) (*Message, error) {
	m, err := ReadMessage(&sliceReader{b: b})
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, invalid("truncated message")
		}
		return nil, err
	}
	return m, nil
}

type sliceReader struct {
	b   []byte
	off int
}

func (s *sliceReader) Read(p []byte) (int, error) {
	if s.off >= len(s.b) {
		return 0, io.EOF
	}
	n := copy(p, s.b[s.off:])
	s.off += n
	return n, nil
}

func decodeMessage(buf []byte, order binary.ByteOrder, hdrLen int) (*Message, error) {
	m := &Message{Type: buf[1], Flags: buf[2], Serial: order.Uint32(buf[8:])}
	if m.Serial == 0 {
		return nil, invalid("serial 0")
	}
	left := maxValues
	h := &decoder{b: buf[:hdrLen], order: order, pos: 12, left: &left}
	fv, err := h.value("a(yv)", 0, 0, 0)
	if err != nil {
		return nil, err
	}
	if err := h.pad(hdrLen); err != nil {
		return nil, err
	}
	for _, e := range fv.([]any) {
		st := e.([]any)
		m.Fields = append(m.Fields, HeaderField{Code: st[0].(byte), Value: st[1].(Variant)})
	}
	if m.Type < TypeMethodCall || m.Type > TypeSignal {
		return m, nil // unknown types are ignored by the caller (spec)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	body := buf[hdrLen:]
	types, err := splitSignature(string(m.Signature()))
	if err != nil {
		return nil, err
	}
	if len(types) == 0 && len(body) > 0 {
		return nil, invalid("body without a signature")
	}
	d := &decoder{b: body, order: order, left: &left}
	for _, t := range types {
		v, err := d.value(t, 0, 0, 0)
		if err != nil {
			return nil, err
		}
		m.Body = append(m.Body, v)
	}
	if d.pos != len(body) {
		return nil, invalid("%d trailing body bytes", len(body)-d.pos)
	}
	return m, nil
}

// --- signatures ---

// alignOf returns the wire alignment of a type code.
func alignOf(c byte) int {
	switch c {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'b', 'i', 'u', 's', 'o', 'a':
		return 4
	}
	return 8 // x t d ( {
}

func isBasic(c byte) bool { return strings.IndexByte("ybnqiuxtdsog", c) >= 0 }

// splitSignature validates sig and returns its complete types. 'h' (unix
// fd) and unknown codes are refused.
func splitSignature(sig string) ([]string, error) {
	if len(sig) > MaxSignatureLen {
		return nil, invalid("signature longer than %d", MaxSignatureLen)
	}
	var out []string
	for i := 0; i < len(sig); {
		n, err := completeType(sig[i:], 0, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, sig[i:i+n])
		i += n
	}
	return out, nil
}

// completeType returns the length of the single complete type at the start
// of s.
func completeType(s string, arrays, structs int) (int, error) {
	if s == "" {
		return 0, invalid("signature ends early")
	}
	switch c := s[0]; {
	case isBasic(c) || c == 'v':
		return 1, nil
	case c == 'a':
		if arrays+1 > maxArrayDepth {
			return 0, invalid("arrays nested deeper than %d", maxArrayDepth)
		}
		if len(s) > 1 && s[1] == '{' {
			if structs+1 > maxStructDepth {
				return 0, invalid("structs nested deeper than %d", maxStructDepth)
			}
			if len(s) < 3 || !isBasic(s[2]) {
				return 0, invalid("dict key must be a basic type")
			}
			n, err := completeType(s[3:], arrays+1, structs+1)
			if err != nil {
				return 0, err
			}
			if len(s) <= 3+n || s[3+n] != '}' {
				return 0, invalid("dict entry must have exactly two types")
			}
			return 4 + n, nil
		}
		n, err := completeType(s[1:], arrays+1, structs)
		return 1 + n, err
	case c == '(':
		if structs+1 > maxStructDepth {
			return 0, invalid("structs nested deeper than %d", maxStructDepth)
		}
		i := 1
		for {
			if i >= len(s) {
				return 0, invalid("unterminated struct")
			}
			if s[i] == ')' {
				if i == 1 {
					return 0, invalid("empty struct")
				}
				return i + 1, nil
			}
			n, err := completeType(s[i:], arrays, structs+1)
			if err != nil {
				return 0, err
			}
			i += n
		}
	case c == 'h':
		return 0, invalid("unix fds ('h') are not supported")
	default:
		return 0, invalid("unknown type code %q", c)
	}
}

// SignatureOf infers the D-Bus signature of a Go value: byte y, bool b,
// int16 n, uint16 q, int32 i, uint32 u, int64 x, uint64 t, float64 d,
// string s, ObjectPath o, Signature g, Variant v, []byte ay, []string as,
// []ObjectPath ao, map[string]Variant a{sv}. Other types (structs,
// generic arrays) need an explicit Variant.
func SignatureOf(v any) (Signature, error) {
	switch v.(type) {
	case byte:
		return "y", nil
	case bool:
		return "b", nil
	case int16:
		return "n", nil
	case uint16:
		return "q", nil
	case int32:
		return "i", nil
	case uint32:
		return "u", nil
	case int64:
		return "x", nil
	case uint64:
		return "t", nil
	case float64:
		return "d", nil
	case string:
		return "s", nil
	case ObjectPath:
		return "o", nil
	case Signature:
		return "g", nil
	case Variant:
		return "v", nil
	case []byte:
		return "ay", nil
	case []string:
		return "as", nil
	case []ObjectPath:
		return "ao", nil
	case map[string]Variant:
		return "a{sv}", nil
	}
	return "", fmt.Errorf("dbus: cannot infer a signature for %T", v)
}

// --- names and paths ---

func validPath(p string) error {
	if p == "/" {
		return nil
	}
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return invalid("object path %q", p)
	}
	for _, el := range strings.Split(p[1:], "/") {
		if el == "" || !nameChars(el, false) {
			return invalid("object path %q", p)
		}
	}
	return nil
}

// nameChars: [A-Za-z0-9_] (plus '-' when dash).
func nameChars(s string, dash bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || dash && c == '-') {
			return false
		}
	}
	return true
}

func validMember(s string) error {
	if s == "" || len(s) > 255 || !nameChars(s, false) || s[0] >= '0' && s[0] <= '9' {
		return invalid("member name %q", s)
	}
	return nil
}

func validInterface(s string) error {
	els := strings.Split(s, ".")
	if len(s) > 255 || len(els) < 2 {
		return invalid("interface or error name %q", s)
	}
	for _, e := range els {
		if e == "" || !nameChars(e, false) || e[0] >= '0' && e[0] <= '9' {
			return invalid("interface or error name %q", s)
		}
	}
	return nil
}

func validBusName(s string) error {
	if len(s) > 255 || s == "" {
		return invalid("bus name %q", s)
	}
	if s == "org.freedesktop.DBus" {
		return nil
	}
	unique := s[0] == ':'
	if unique {
		s = s[1:]
	}
	els := strings.Split(s, ".")
	if len(els) < 2 {
		return invalid("bus name %q", s)
	}
	for _, e := range els {
		if e == "" || !nameChars(e, true) || !unique && e[0] >= '0' && e[0] <= '9' {
			return invalid("bus name %q", s)
		}
	}
	return nil
}

// --- encoder ---

type encoder struct{ b []byte }

func (e *encoder) align(n int) {
	for len(e.b)%n != 0 {
		e.b = append(e.b, 0)
	}
}

func (e *encoder) u32(v uint32) {
	e.align(4)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}

func (e *encoder) str(s string, t byte) error {
	if !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
		return invalid("string is not valid UTF-8 without NUL")
	}
	if len(s) > MaxMessageLen {
		return invalid("string too long")
	}
	switch t {
	case 'o':
		if err := validPath(s); err != nil {
			return err
		}
	case 'g':
		if _, err := splitSignature(s); err != nil {
			return err
		}
		e.b = append(e.b, byte(len(s)))
		e.b = append(e.b, s...)
		e.b = append(e.b, 0)
		return nil
	}
	e.u32(uint32(len(s)))
	e.b = append(e.b, s...)
	e.b = append(e.b, 0)
	return nil
}

func typeErr(t string, v any) error {
	return fmt.Errorf("dbus: cannot encode %T as %q", v, t)
}

// value encodes v as the single complete type t.
func (e *encoder) value(t string, v any, arrays, structs, total int) error {
	if total > maxTotalDepth {
		return invalid("values nested deeper than %d", maxTotalDepth)
	}
	if len(e.b) > MaxMessageLen {
		return invalid("message longer than %d", MaxMessageLen)
	}
	switch t[0] {
	case 'y':
		x, ok := v.(byte)
		if !ok {
			return typeErr(t, v)
		}
		e.b = append(e.b, x)
	case 'b':
		x, ok := v.(bool)
		if !ok {
			return typeErr(t, v)
		}
		var u uint32
		if x {
			u = 1
		}
		e.u32(u)
	case 'n', 'q':
		var u uint16
		switch x := v.(type) {
		case int16:
			if t[0] != 'n' {
				return typeErr(t, v)
			}
			u = uint16(x)
		case uint16:
			if t[0] != 'q' {
				return typeErr(t, v)
			}
			u = x
		default:
			return typeErr(t, v)
		}
		e.align(2)
		e.b = binary.LittleEndian.AppendUint16(e.b, u)
	case 'i':
		x, ok := v.(int32)
		if !ok {
			return typeErr(t, v)
		}
		e.u32(uint32(x))
	case 'u':
		x, ok := v.(uint32)
		if !ok {
			return typeErr(t, v)
		}
		e.u32(x)
	case 'x', 't', 'd':
		var u uint64
		switch x := v.(type) {
		case int64:
			if t[0] != 'x' {
				return typeErr(t, v)
			}
			u = uint64(x)
		case uint64:
			if t[0] != 't' {
				return typeErr(t, v)
			}
			u = x
		case float64:
			if t[0] != 'd' {
				return typeErr(t, v)
			}
			u = math.Float64bits(x)
		default:
			return typeErr(t, v)
		}
		e.align(8)
		e.b = binary.LittleEndian.AppendUint64(e.b, u)
	case 's':
		x, ok := v.(string)
		if !ok {
			return typeErr(t, v)
		}
		return e.str(x, 's')
	case 'o':
		var s string
		switch x := v.(type) {
		case ObjectPath:
			s = string(x)
		default:
			return typeErr(t, v)
		}
		return e.str(s, 'o')
	case 'g':
		x, ok := v.(Signature)
		if !ok {
			return typeErr(t, v)
		}
		return e.str(string(x), 'g')
	case 'v':
		x, ok := v.(Variant)
		if !ok {
			return typeErr(t, v)
		}
		types, err := splitSignature(string(x.Sig))
		if err != nil {
			return err
		}
		if len(types) != 1 {
			return invalid("variant signature %q is not one complete type", x.Sig)
		}
		if err := e.str(string(x.Sig), 'g'); err != nil {
			return err
		}
		return e.value(types[0], x.Value, arrays, structs, total+1)
	case 'a':
		return e.array(t, v, arrays+1, structs, total+1)
	case '(':
		x, ok := v.([]any)
		if !ok {
			return typeErr(t, v)
		}
		e.align(8)
		i := 1
		for _, m := range x {
			if i >= len(t)-1 {
				return invalid("struct %q has too many values", t)
			}
			n, err := completeType(t[i:], arrays, structs+1)
			if err != nil {
				return err
			}
			if err := e.value(t[i:i+n], m, arrays, structs+1, total+1); err != nil {
				return err
			}
			i += n
		}
		if i != len(t)-1 {
			return invalid("struct %q has too few values", t)
		}
	default:
		return invalid("unknown type code %q", t[0])
	}
	return nil
}

// array encodes v as the array type t ("a...").
func (e *encoder) array(t string, v any, arrays, structs, total int) error {
	elem := t[1:]
	e.u32(0)
	lenAt := len(e.b) - 4
	e.align(alignOf(elem[0]))
	start := len(e.b)
	each := func(n int, f func(i int) error) error {
		for i := 0; i < n; i++ {
			if err := f(i); err != nil {
				return err
			}
			if len(e.b)-start > MaxArrayLen {
				return invalid("array longer than %d", MaxArrayLen)
			}
		}
		return nil
	}
	var err error
	if elem[0] == '{' {
		kt, vt := elem[1:2], elem[2:len(elem)-1]
		entry := func(k, val any) error {
			e.align(8)
			if err := e.value(kt, k, arrays, structs+1, total+1); err != nil {
				return err
			}
			return e.value(vt, val, arrays, structs+1, total+1)
		}
		switch x := v.(type) {
		case map[string]Variant:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			err = each(len(keys), func(i int) error { return entry(keys[i], x[keys[i]]) })
		case []DictEntry:
			err = each(len(x), func(i int) error { return entry(x[i].Key, x[i].Value) })
		case map[any]any:
			keys := make([]any, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
			err = each(len(keys), func(i int) error { return entry(keys[i], x[keys[i]]) })
		default:
			return typeErr(t, v)
		}
	} else {
		switch x := v.(type) {
		case []byte:
			if elem != "y" {
				return typeErr(t, v)
			}
			if len(x) > MaxArrayLen {
				return invalid("array longer than %d", MaxArrayLen)
			}
			e.b = append(e.b, x...)
		case []string:
			err = each(len(x), func(i int) error { return e.value(elem, x[i], arrays, structs, total) })
		case []ObjectPath:
			err = each(len(x), func(i int) error { return e.value(elem, x[i], arrays, structs, total) })
		case []any:
			err = each(len(x), func(i int) error { return e.value(elem, x[i], arrays, structs, total) })
		default:
			return typeErr(t, v)
		}
	}
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(e.b[lenAt:], uint32(len(e.b)-start))
	return nil
}

// DictEntry is one entry of a decoded dict that is neither a{sv} nor
// keyed by a basic type usable as a Go map key in a deterministic order.
type DictEntry struct {
	Key, Value any
}

// --- decoder ---

type decoder struct {
	b     []byte
	pos   int
	order binary.ByteOrder
	left  *int // values this message may still decode (maxValues)
}

// spend counts one decoded value against the message's budget.
func (d *decoder) spend() error {
	*d.left--
	if *d.left < 0 {
		return invalid("more than %d values in one message", maxValues)
	}
	return nil
}

// align skips padding to n, which must be zero bytes.
func (d *decoder) align(n int) error {
	p := (d.pos + n - 1) / n * n
	if p > len(d.b) {
		return invalid("truncated (padding)")
	}
	for _, c := range d.b[d.pos:p] {
		if c != 0 {
			return invalid("non-zero padding")
		}
	}
	d.pos = p
	return nil
}

// pad checks the bytes up to end are zero padding.
func (d *decoder) pad(end int) error {
	if end-d.pos >= 8 || end < d.pos {
		return invalid("header length mismatch")
	}
	for _, c := range d.b[d.pos:end] {
		if c != 0 {
			return invalid("non-zero padding")
		}
	}
	d.pos = end
	return nil
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.b)-d.pos {
		return nil, invalid("truncated")
	}
	b := d.b[d.pos : d.pos+n]
	d.pos += n
	return b, nil
}

func (d *decoder) u32() (uint32, error) {
	if err := d.align(4); err != nil {
		return 0, err
	}
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return d.order.Uint32(b), nil
}

func (d *decoder) str(t byte) (string, error) {
	var n int
	if t == 'g' {
		b, err := d.take(1)
		if err != nil {
			return "", err
		}
		n = int(b[0])
	} else {
		u, err := d.u32()
		if err != nil {
			return "", err
		}
		if uint64(u) >= uint64(len(d.b)-d.pos) {
			return "", invalid("string length %d past the end", u)
		}
		n = int(u)
	}
	b, err := d.take(n + 1)
	if err != nil {
		return "", err
	}
	if b[n] != 0 {
		return "", invalid("string not NUL-terminated")
	}
	s := string(b[:n])
	if strings.IndexByte(s, 0) >= 0 || !utf8.ValidString(s) {
		return "", invalid("string is not valid UTF-8 without NUL")
	}
	switch t {
	case 'o':
		if err := validPath(s); err != nil {
			return "", err
		}
	case 'g':
		if _, err := splitSignature(s); err != nil {
			return "", err
		}
	}
	return s, nil
}

// value decodes the single complete type t. Decoded Go types: see
// SignatureOf; arrays of other types are []any, a{sv} is
// map[string]Variant, other dicts are []DictEntry, structs are []any.
func (d *decoder) value(t string, arrays, structs, total int) (any, error) {
	if total > maxTotalDepth {
		return nil, invalid("values nested deeper than %d", maxTotalDepth)
	}
	if err := d.spend(); err != nil {
		return nil, err
	}
	switch t[0] {
	case 'y':
		b, err := d.take(1)
		if err != nil {
			return nil, err
		}
		return b[0], nil
	case 'b':
		u, err := d.u32()
		if err != nil {
			return nil, err
		}
		if u > 1 {
			return nil, invalid("boolean %d", u)
		}
		return u == 1, nil
	case 'n', 'q':
		if err := d.align(2); err != nil {
			return nil, err
		}
		b, err := d.take(2)
		if err != nil {
			return nil, err
		}
		u := d.order.Uint16(b)
		if t[0] == 'n' {
			return int16(u), nil
		}
		return u, nil
	case 'i':
		u, err := d.u32()
		return int32(u), err
	case 'u':
		return d.u32()
	case 'x', 't', 'd':
		if err := d.align(8); err != nil {
			return nil, err
		}
		b, err := d.take(8)
		if err != nil {
			return nil, err
		}
		u := d.order.Uint64(b)
		switch t[0] {
		case 'x':
			return int64(u), nil
		case 't':
			return u, nil
		}
		return math.Float64frombits(u), nil
	case 's':
		return d.str('s')
	case 'o':
		s, err := d.str('o')
		return ObjectPath(s), err
	case 'g':
		s, err := d.str('g')
		return Signature(s), err
	case 'v':
		s, err := d.str('g')
		if err != nil {
			return nil, err
		}
		types, err := splitSignature(s)
		if err != nil {
			return nil, err
		}
		if len(types) != 1 {
			return nil, invalid("variant signature %q is not one complete type", s)
		}
		// The variant's contents restart the per-kind depth count only
		// within the total limit.
		if _, err := completeType(s, arrays, structs); err != nil {
			return nil, err
		}
		v, err := d.value(s, arrays, structs, total+1)
		if err != nil {
			return nil, err
		}
		return Variant{Sig: Signature(s), Value: v}, nil
	case 'a':
		return d.array(t, arrays+1, structs, total+1)
	case '(':
		if err := d.align(8); err != nil {
			return nil, err
		}
		var out []any
		for i := 1; i < len(t)-1; {
			n, err := completeType(t[i:], arrays, structs+1)
			if err != nil {
				return nil, err
			}
			v, err := d.value(t[i:i+n], arrays, structs+1, total+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			i += n
		}
		return out, nil
	}
	return nil, invalid("unknown type code %q", t[0])
}

func (d *decoder) array(t string, arrays, structs, total int) (any, error) {
	if arrays > maxArrayDepth {
		return nil, invalid("arrays nested deeper than %d", maxArrayDepth)
	}
	n, err := d.u32()
	if err != nil {
		return nil, err
	}
	if n > MaxArrayLen {
		return nil, invalid("array length %d exceeds %d", n, MaxArrayLen)
	}
	elem := t[1:]
	if err := d.align(alignOf(elem[0])); err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(d.b)-d.pos) {
		return nil, invalid("array length %d past the end", n)
	}
	end := d.pos + int(n)
	sub := &decoder{b: d.b[:end], pos: d.pos, order: d.order, left: d.left}
	defer func() { d.pos = sub.pos }()
	switch {
	case elem == "y":
		b, _ := sub.take(int(n))
		return append([]byte(nil), b...), nil
	case elem == "s":
		out := []string{}
		for sub.pos < end {
			if err := sub.spend(); err != nil {
				return nil, err
			}
			s, err := sub.str('s')
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	case elem == "o":
		out := []ObjectPath{}
		for sub.pos < end {
			if err := sub.spend(); err != nil {
				return nil, err
			}
			s, err := sub.str('o')
			if err != nil {
				return nil, err
			}
			out = append(out, ObjectPath(s))
		}
		return out, nil
	case elem[0] == '{':
		if structs+1 > maxStructDepth {
			return nil, invalid("structs nested deeper than %d", maxStructDepth)
		}
		kt, vt := elem[1:2], elem[2:len(elem)-1]
		var sv map[string]Variant
		var entries []DictEntry
		if elem == "{sv}" {
			sv = map[string]Variant{}
		}
		for sub.pos < end {
			if err := sub.align(8); err != nil {
				return nil, err
			}
			k, err := sub.value(kt, arrays, structs+1, total+1)
			if err != nil {
				return nil, err
			}
			v, err := sub.value(vt, arrays, structs+1, total+1)
			if err != nil {
				return nil, err
			}
			if sv != nil {
				ks := k.(string)
				if _, dup := sv[ks]; dup {
					return nil, invalid("duplicate dict key %q", ks)
				}
				sv[ks] = v.(Variant)
			} else {
				entries = append(entries, DictEntry{Key: k, Value: v})
			}
		}
		if sv != nil {
			return sv, nil
		}
		return entries, nil
	default:
		out := []any{}
		for sub.pos < end {
			v, err := sub.value(elem, arrays, structs, total)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
}
