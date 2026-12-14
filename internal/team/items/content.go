package items

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// The plaintext of a team item version (what NewVersion encrypts) is a
// list of named fields:
//
//	"coffer-ti" | version (1) | u16 count | count × (u8 nameLen | name |
//	u8 flags (1: secret) | u32 len | value)
//
// big endian, the main field first. Names are 1 to MaxFieldName bytes and
// unique. The agent refuses to write content that does not decode (so a
// reader never spends a grant use on an item it cannot open), and a
// reader refuses a version it does not know.
const (
	contentMagic = "coffer-ti"
	// ContentVersion is the content format this build writes and reads.
	ContentVersion = 1
	// MaxContentFields and MaxFieldName bound a content encoding.
	MaxContentFields = 300
	MaxFieldName     = 255
)

// ErrContent: content not in the format above (or too large).
var ErrContent = errors.New("items: team item content not in a known format")

// Field is one field of a team item's content.
type Field struct {
	Name   string
	Secret bool // not a plain field where it came from
	Value  []byte
}

// EncodeContent frames fs (the caller wipes the result). It refuses what
// DecodeContent would refuse: no fields, more than MaxContentFields, an
// empty, long or repeated name, or more than MaxContent bytes in all.
func EncodeContent(fs []Field) ([]byte, error) {
	if len(fs) == 0 || len(fs) > MaxContentFields {
		return nil, fmt.Errorf("%w: %d fields (1 to %d)", ErrContent, len(fs), MaxContentFields)
	}
	n := len(contentMagic) + 1 + 2
	seen := map[string]bool{}
	for _, f := range fs {
		if len(f.Name) == 0 || len(f.Name) > MaxFieldName {
			return nil, fmt.Errorf("%w: a field name of %d bytes (1 to %d)", ErrContent, len(f.Name), MaxFieldName)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("%w: field %q twice", ErrContent, f.Name)
		}
		seen[f.Name] = true
		n += 1 + len(f.Name) + 1 + 4 + len(f.Value)
	}
	if n > MaxContent {
		return nil, fmt.Errorf("%w: %d bytes, at most %d", ErrContent, n, MaxContent)
	}
	b := make([]byte, 0, n)
	b = append(b, contentMagic...)
	b = append(b, ContentVersion)
	b = binary.BigEndian.AppendUint16(b, uint16(len(fs)))
	for _, f := range fs {
		b = append(b, byte(len(f.Name)))
		b = append(b, f.Name...)
		flag := byte(0)
		if f.Secret {
			flag = 1
		}
		b = append(b, flag)
		b = binary.BigEndian.AppendUint32(b, uint32(len(f.Value)))
		b = append(b, f.Value...)
	}
	return b, nil
}

// DecodeContent parses an EncodeContent encoding strictly. The values
// alias b (wiping b wipes them).
func DecodeContent(b []byte) ([]Field, error) {
	rest, ok := bytes.CutPrefix(b, []byte(contentMagic))
	if !ok || len(rest) < 1 {
		return nil, ErrContent
	}
	if rest[0] != ContentVersion {
		return nil, fmt.Errorf("%w: format version %d, this coffer reads version %d (upgrade it)", ErrContent, rest[0], ContentVersion)
	}
	rest = rest[1:]
	if len(rest) < 2 {
		return nil, ErrContent
	}
	count := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if count == 0 || count > MaxContentFields {
		return nil, ErrContent
	}
	seen := map[string]bool{}
	out := make([]Field, 0, count)
	for range count {
		if len(rest) < 1 || rest[0] == 0 || len(rest) < 1+int(rest[0])+5 {
			return nil, ErrContent
		}
		nl := int(rest[0])
		name := string(rest[1 : 1+nl])
		flag := rest[1+nl]
		vl := binary.BigEndian.Uint32(rest[2+nl:])
		rest = rest[6+nl:]
		if flag > 1 || seen[name] || uint64(vl) > uint64(len(rest)) {
			return nil, ErrContent
		}
		seen[name] = true
		out = append(out, Field{Name: name, Secret: flag == 1, Value: rest[:vl:vl]})
		rest = rest[vl:]
	}
	if len(rest) != 0 {
		return nil, ErrContent
	}
	return out, nil
}
