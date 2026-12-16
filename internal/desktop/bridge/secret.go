package bridge

import (
	"encoding/base64"
	"errors"

	"coffer/internal/secmem"
)

// secret is a secret argument: base64 in the JSON, decoded straight from
// the message buffer into a fresh slice (the JSON is never copied into a Go
// string). An empty string decodes as nil (absent).
type secret []byte

var errNotBase64 = errors.New("secret is not base64")

// UnmarshalJSON decodes a JSON string of standard base64. data is a slice
// of the message buffer, which Handle wipes.
func (s *secret) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*s = nil
		return nil
	}
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errNotBase64
	}
	in := data[1 : len(data)-1]
	if len(in) == 0 {
		*s = nil
		return nil
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(in)))
	n, err := base64.StdEncoding.Strict().Decode(out, in)
	if err != nil {
		secmem.Wipe(out)
		return errNotBase64
	}
	*s = out[:n:n]
	return nil
}

// wipe zeroes every secret given.
func wipe(ss ...[]byte) {
	for _, s := range ss {
		secmem.Wipe(s)
	}
}

// wipeMap zeroes every value of m.
func wipeMap(m map[string][]byte) {
	for _, v := range m {
		secmem.Wipe(v)
	}
}
