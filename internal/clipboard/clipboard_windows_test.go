//go:build windows

package clipboard

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"unicode/utf16"
)

// fakeClip records what a write puts on the clipboard, in one session.
type fakeClip struct {
	open, opened int
	data         map[string][]byte
	order        []string
	failSet      string
}

func (f *fakeClip) ops() clipOps {
	name := func(format uint32) string {
		if format == cfUnicodeText {
			return "CF_UNICODETEXT"
		}
		return f.order[format-0xC000]
	}
	return clipOps{
		open:  func() error { f.open++; f.opened++; return nil },
		close: func() { f.open-- },
		empty: func() error {
			if f.open != 1 {
				return errors.New("EmptyClipboard outside a session")
			}
			f.data = map[string][]byte{}
			return nil
		},
		register: func(n string) (uint32, error) {
			for i, o := range f.order {
				if o == n {
					return uint32(0xC000 + i), nil
				}
			}
			f.order = append(f.order, n)
			return uint32(0xC000 + len(f.order) - 1), nil
		},
		set: func(format uint32, b []byte) error {
			if f.open != 1 {
				return errors.New("SetClipboardData outside a session")
			}
			n := name(format)
			if n == f.failSet {
				return errors.New("SetClipboardData failed")
			}
			f.data[n] = append([]byte(nil), b...)
			return nil
		},
		seq: func() uint32 { return 7 },
	}
}

// C-02: the secret is placed together with the formats that keep it out
// of Windows clipboard history and Cloud Clipboard, in the same session.
func TestClipboardWriteExcludesHistoryAndCloud(t *testing.T) {
	f := &fakeClip{}
	tok, err := writeClipboard(f.ops(), []byte("s3cret"))
	if err != nil || tok != uint32(7) {
		t.Fatalf("write: %v, %v", tok, err)
	}
	if f.opened != 1 || f.open != 0 {
		t.Fatalf("%d sessions, open=%d; want one closed session", f.opened, f.open)
	}
	for _, n := range []string{"CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		if b, ok := f.data[n]; !ok || len(b) != 4 || binary.LittleEndian.Uint32(b) != 0 {
			t.Errorf("%s = %v (present %v), want DWORD 0", n, b, ok)
		}
	}
	if _, ok := f.data["ExcludeClipboardContentFromMonitorProcessing"]; !ok {
		t.Error("ExcludeClipboardContentFromMonitorProcessing not set")
	}
	want := utf16.Encode([]rune("s3cret\x00"))
	got := f.data["CF_UNICODETEXT"]
	if len(got) != 2*len(want) {
		t.Fatalf("text %v", got)
	}
	for i, u := range want {
		if binary.LittleEndian.Uint16(got[2*i:]) != u {
			t.Fatalf("text %v", got)
		}
	}
}

// If a marker cannot be set the secret is never placed (fail closed).
func TestClipboardWriteFailsClosedWithoutMarker(t *testing.T) {
	f := &fakeClip{failSet: "CanIncludeInClipboardHistory"}
	if _, err := writeClipboard(f.ops(), []byte("s3cret")); err == nil {
		t.Fatal("write succeeded without the history marker")
	}
	if _, ok := f.data["CF_UNICODETEXT"]; ok {
		t.Fatal("secret placed although a marker failed")
	}
	if f.open != 0 {
		t.Fatal("clipboard left open")
	}
}

// TestRealClipboardMarkers uses the real clipboard (one non-secret value,
// cleared at once). Opt-in: COFFER_TEST_REAL_CLIPBOARD=1.
func TestRealClipboardMarkers(t *testing.T) {
	if os.Getenv("COFFER_TEST_REAL_CLIPBOARD") != "1" {
		t.Skip("set COFFER_TEST_REAL_CLIPBOARD=1 to write to the real clipboard")
	}
	var c systemClip
	tok, err := c.Write([]byte("coffer clipboard marker test"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Clear()
	if !c.Holds(tok) {
		t.Fatal("Holds = false right after Write")
	}
	for name, want := range map[string]int{"ExcludeClipboardContentFromMonitorProcessing": -1,
		"CanIncludeInClipboardHistory": 0, "CanUploadToCloudClipboard": 0} {
		v, ok, err := readClipboardDWORD(name)
		if err != nil || !ok || want >= 0 && v != uint32(want) {
			t.Errorf("%s: value %d present %v err %v", name, v, ok, err)
		}
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
}
