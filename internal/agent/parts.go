package agent

import "encoding/binary"

// Part is one named secret of a multi-part Request.Secret or
// Response.Secret (field values, lock passwords). Parts never pass through
// encoding/json: they are framed by encodeParts and spliced into the line
// by writeMsg like any other secret.
type Part struct {
	Name  string
	Value []byte
}

// Part names: the item lock password, a new item lock password, and the
// value of field NAME ("value.NAME").
const (
	partLock        = "lock"
	partNewLock     = "new-lock"
	partValuePrefix = "value."
)

// Bounds of a parts encoding: at most maxParts parts (a value for each of
// vault.MaxFields fields, the lock passwords, and room), names of 1 to
// maxPartName bytes ("value." and a field name of up to 64 bytes).
const (
	maxParts    = 300
	maxPartName = 80
)

// encodeParts frames ps as u16 count | count × (u8 nameLen | name | u32
// len | value), all big endian. The result is a fresh buffer holding the
// values: the caller wipes it. Names must be 1..maxPartName bytes and
// unique, and there must be at most maxParts parts (decodeParts refuses
// anything else).
func encodeParts(ps []Part) []byte {
	n := 2
	for _, p := range ps {
		n += 1 + len(p.Name) + 4 + len(p.Value)
	}
	b := make([]byte, 0, n)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ps)))
	for _, p := range ps {
		b = append(b, byte(len(p.Name)))
		b = append(b, p.Name...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(p.Value)))
		b = append(b, p.Value...)
	}
	return b
}

// EncodeParts is encodeParts for callers outside the package (the CLI
// frames a multi-part Request.Secret with it, e.g. team-found-start's
// token and knock). The caller wipes the result.
func EncodeParts(ps []Part) []byte { return encodeParts(ps) }

// decodeParts parses an encodeParts encoding strictly: the count at most
// maxParts, every name 1..maxPartName bytes and unique, every length
// within the input, and nothing left over. The values alias sec (wiping
// sec wipes them).
func decodeParts(sec []byte) (map[string][]byte, bool) {
	if len(sec) < 2 {
		return nil, false
	}
	count := int(binary.BigEndian.Uint16(sec))
	if count > maxParts {
		return nil, false
	}
	rest := sec[2:]
	m := make(map[string][]byte, count)
	for range count {
		if len(rest) < 1 {
			return nil, false
		}
		nl := int(rest[0])
		rest = rest[1:]
		if nl == 0 || nl > maxPartName || len(rest) < nl+4 {
			return nil, false
		}
		name := string(rest[:nl])
		rest = rest[nl:]
		vl := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(vl) > uint64(len(rest)) {
			return nil, false
		}
		if _, dup := m[name]; dup {
			return nil, false
		}
		m[name] = rest[:vl:vl]
		rest = rest[vl:]
	}
	if len(rest) != 0 {
		return nil, false
	}
	return m, true
}
