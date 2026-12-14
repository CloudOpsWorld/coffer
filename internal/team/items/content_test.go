package items

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestContentRoundTrip(t *testing.T) {
	in := []Field{{Name: "a", Secret: true, Value: []byte("1")}, {Name: "b", Value: []byte{}}}
	b, err := EncodeContent(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeContent(b)
	if err != nil || !reflect.DeepEqual(out, in) {
		t.Fatalf("%+v %v", out, err)
	}
}

// TestContentEncodeRefuses: what would not decode is never encoded (no
// silent truncation of a count or a name length).
func TestContentEncodeRefuses(t *testing.T) {
	many := make([]Field, MaxContentFields+1)
	for i := range many {
		many[i] = Field{Name: fmt.Sprint("f", i)}
	}
	for name, fs := range map[string][]Field{
		"none":      nil,
		"too many":  many,
		"long name": {{Name: strings.Repeat("n", MaxFieldName+1)}},
		"empty":     {{Name: ""}},
		"duplicate": {{Name: "a"}, {Name: "a"}},
		"too large": {{Name: "a", Value: make([]byte, MaxContent)}},
	} {
		if _, err := EncodeContent(fs); !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := EncodeContent(many[:MaxContentFields]); err != nil {
		t.Errorf("max fields: %v", err)
	}
	if _, err := EncodeContent([]Field{{Name: strings.Repeat("n", MaxFieldName)}}); err != nil {
		t.Errorf("max name: %v", err)
	}
}

func TestContentDecodeRefuses(t *testing.T) {
	good, _ := EncodeContent([]Field{{Name: "a", Value: []byte("1")}})
	newer := bytes.Clone(good)
	newer[len(contentMagic)] = ContentVersion + 1
	dup := []byte(contentMagic + "\x01\x00\x02\x01a\x00\x00\x00\x00\x00\x01a\x00\x00\x00\x00\x00")
	for name, b := range map[string][]byte{
		"empty": nil, "raw": []byte("hunter2"), "short": good[:len(good)-1], "trailing": append(bytes.Clone(good), 0),
		"newer version": newer, "duplicate": dup, "zero fields": []byte(contentMagic + "\x01\x00\x00"),
	} {
		if _, err := DecodeContent(b); !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := DecodeContent(newer); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Errorf("newer version: %v", err)
	}
}

func FuzzDecodeContent(f *testing.F) {
	good, _ := EncodeContent([]Field{{Name: "a", Secret: true, Value: []byte("1")}})
	f.Add(good)
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := DecodeContent(b)
		if err != nil {
			return
		}
		again, err := EncodeContent(fs)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}
