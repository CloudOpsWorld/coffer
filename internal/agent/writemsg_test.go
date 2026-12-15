package agent

import (
	"bytes"
	"errors"
	"testing"
)

// writeMsg refuses a message no reader accepts before writing anything,
// and still writes one at the limit.
func TestWriteMsgRefusesOversize(t *testing.T) {
	var w bytes.Buffer
	if err := writeMsg(&w, Response{}, make([]byte, maxResponse+1)); !errors.Is(err, errMsgTooLarge) {
		t.Fatalf("oversize secret: %v, want errMsgTooLarge", err)
	}
	if err := writeMsg(&w, Response{Err: string(make([]byte, maxResponse))}, nil); !errors.Is(err, errMsgTooLarge) {
		t.Fatalf("oversize JSON: %v, want errMsgTooLarge", err)
	}
	if w.Len() != 0 {
		t.Fatalf("%d bytes written for a refused message", w.Len())
	}
	if err := writeMsg(&w, Response{}, []byte("s3cret")); err != nil || !bytes.HasSuffix(w.Bytes(), []byte("\n")) {
		t.Fatalf("small message: %v, %q", err, w.Bytes())
	}
}
