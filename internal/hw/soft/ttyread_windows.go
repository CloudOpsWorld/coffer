//go:build windows

package soft

import (
	"context"
	"fmt"
	"os"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modkernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procReadConsoleInput = modkernel32.NewProc("ReadConsoleInputW")
)

// inputRecord is INPUT_RECORD; for EventType KEY_EVENT, Event holds a
// KEY_EVENT_RECORD (bKeyDown int32, wRepeatCount, wVirtualKeyCode,
// wVirtualScanCode, UnicodeChar uint16, dwControlKeyState uint32). Event
// is [4]uint32 so it is 4-byte aligned like the union it stands for.
type inputRecord struct {
	EventType uint16
	_         uint16
	Event     [4]uint32
}

func (r *inputRecord) key() (down bool, repeat uint16, ch uint16) {
	k := (*struct {
		KeyDown         int32
		RepeatCount     uint16
		VirtualKeyCode  uint16
		VirtualScanCode uint16
		UnicodeChar     uint16
		ControlKeyState uint32
	})(unsafe.Pointer(&r.Event[0]))
	return k.KeyDown != 0, k.RepeatCount, k.UnicodeChar
}

func readConsoleInput(h windows.Handle, recs []inputRecord) (int, error) {
	var n uint32
	r, _, err := procReadConsoleInput.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)),
		uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return 0, err
	}
	return int(n), nil
}

// readTTYCancellable reads one passphrase line from the console input
// handle f, and gives up when ctx ends without leaving anything behind
// (V-CDE-01). It never blocks in ReadConsole: it waits on the console
// handle and a cancel event together (WaitForMultipleObjects) and then
// takes only the input records already queued (ReadConsoleInputW, which
// does not echo), on the calling goroutine. Key presses are assembled
// into the line here: Enter ends it, Backspace drops a character, other
// keys without a character are skipped. With ENABLE_PROCESSED_INPUT kept,
// Ctrl+C stays a signal. The console mode is put back on every return.
func readTTYCancellable(ctx context.Context, f *os.File) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return nil, err
	}
	raw := mode&^(windows.ENABLE_ECHO_INPUT|windows.ENABLE_LINE_INPUT|windows.ENABLE_MOUSE_INPUT|
		windows.ENABLE_WINDOW_INPUT) | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, raw); err != nil {
		return nil, err
	}
	defer windows.SetConsoleMode(h, mode)

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("cancel event: %w", err)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(fired)
		windows.SetEvent(ev)
	})
	defer func() {
		if !stop() {
			<-fired // SetEvent is done: the handle can be closed
		}
		windows.CloseHandle(ev)
	}()

	var line lineBuf
	defer line.wipe()
	var recs [16]inputRecord
	defer clear(recs[:])
	var high uint16 // a pending UTF-16 high surrogate
	var enc [utf8.UTFMax]byte
	for {
		w, err := windows.WaitForMultipleObjects([]windows.Handle{h, ev}, false, windows.INFINITE)
		if err != nil {
			return nil, err
		}
		switch w {
		case windows.WAIT_OBJECT_0:
		case windows.WAIT_OBJECT_0 + 1:
			return nil, ctx.Err()
		default:
			return nil, fmt.Errorf("wait on the console: %#x", w)
		}
		var queued uint32
		if err := windows.GetNumberOfConsoleInputEvents(h, &queued); err != nil {
			return nil, err
		}
		if queued == 0 {
			continue // ReadConsoleInput would block on an empty queue
		}
		n, err := readConsoleInput(h, recs[:min(int(queued), len(recs))])
		if err != nil {
			return nil, err
		}
		for i := range recs[:n] {
			if recs[i].EventType != windows.KEY_EVENT {
				continue
			}
			down, repeat, ch := recs[i].key()
			if !down || ch == 0 {
				continue
			}
			for ; repeat > 0; repeat-- {
				var c rune
				switch {
				case utf16.IsSurrogate(rune(ch)) && ch < 0xDC00:
					high = ch
					continue
				case utf16.IsSurrogate(rune(ch)):
					c = utf16.DecodeRune(rune(high), rune(ch))
					high = 0
				case ch == '\r':
					c = '\n'
				default:
					c = rune(ch)
				}
				k := utf8.EncodeRune(enc[:], c)
				for _, b := range enc[:k] {
					done, err := line.add(b)
					if err != nil {
						clear(enc[:])
						return nil, err
					}
					if done {
						clear(enc[:])
						return line.take(), nil
					}
				}
				clear(enc[:])
			}
		}
		clear(recs[:n])
	}
}
