//go:build windows

// Package webview2 hosts Microsoft Edge WebView2 in a Win32 window, through
// hand-written COM over golang.org/x/sys/windows (no cgo), locked down as
// desktop spec §8.2–§8.3 require. Every vtable slot and IID here comes from
// WebView2.h of the official SDK Microsoft.Web.WebView2 1.0.4402.50
// (docs/superpowers/research/2026-12-15-webview2-spike.md).
//
// All View methods must be called on the thread that called New: a locked
// OS thread in a COM single-threaded apartment that pumps window messages.
package webview2

import (
	"fmt"
	"sync"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32   = windows.NewLazySystemDLL("ole32.dll")
	shlwapi = windows.NewLazySystemDLL("shlwapi.dll")

	procCoInitializeEx    = ole32.NewProc("CoInitializeEx")
	procCoTaskMemFree     = ole32.NewProc("CoTaskMemFree")
	procSHCreateMemStream = shlwapi.NewProc("SHCreateMemStream")
)

const (
	sOK          = 0
	eNoInterface = 0x80004002
	ptrSize      = unsafe.Sizeof(uintptr(0))
)

// hrError is a failed HRESULT.
type hrError struct {
	op string
	hr uint32
}

func (e *hrError) Error() string { return fmt.Sprintf("webview2: %s: HRESULT 0x%08x", e.op, e.hr) }

func hr(op string, r uintptr) error {
	if int32(r) < 0 {
		return &hrError{op, uint32(r)}
	}
	return nil
}

// ptr reinterprets a COM pointer received as uintptr (a callback argument)
// as unsafe.Pointer. COM objects are not Go memory.
func ptr(u uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&u)) }

// slot returns method i of the COM object obj.
func slot(obj unsafe.Pointer, i int) uintptr {
	vtbl := *(*unsafe.Pointer)(obj)
	return *(*uintptr)(unsafe.Add(vtbl, uintptr(i)*ptrSize))
}

// call invokes method i of obj with args. Pointer arguments are converted
// in the call expression (uintptr(unsafe.Pointer(&x))) and kept alive by
// //go:uintptrescapes (audit E-01).
//
//go:uintptrescapes
func call(obj unsafe.Pointer, i int, args ...uintptr) uintptr {
	all := make([]uintptr, 0, len(args)+1)
	all = append(all, uintptr(obj))
	all = append(all, args...)
	r, _, _ := syscall.SyscallN(slot(obj, i), all...)
	return r
}

func addRef(obj unsafe.Pointer) {
	if obj != nil {
		call(obj, 1)
	}
}

func release(obj unsafe.Pointer) {
	if obj != nil {
		call(obj, 2)
	}
}

// queryInterface asks obj for iid; the result is AddRef'ed.
func queryInterface(obj unsafe.Pointer, iid *windows.GUID) (unsafe.Pointer, error) {
	var out unsafe.Pointer
	if err := hr("QueryInterface", call(obj, 0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))); err != nil {
		return nil, err
	}
	return out, nil
}

// coTaskString copies and frees a CoTaskMemAlloc'ed UTF-16 string.
func coTaskString(p unsafe.Pointer) string {
	if p == nil {
		return ""
	}
	s := windows.UTF16PtrToString((*uint16)(p))
	procCoTaskMemFree.Call(uintptr(p))
	return s
}

// coTaskSecret converts a CoTaskMemAlloc'ed UTF-16 string to UTF-8 in a
// fresh buffer, zeroes the UTF-16 memory and frees it. The caller wipes the
// result (secmem.Wipe).
func coTaskSecret(p unsafe.Pointer) []byte {
	if p == nil {
		return nil
	}
	n := 0
	for *(*uint16)(unsafe.Add(p, n*2)) != 0 {
		n++
	}
	u := unsafe.Slice((*uint16)(p), n)
	out := make([]byte, 0, n*3)
	for i := 0; i < len(u); {
		r := rune(u[i])
		i++
		if utf16.IsSurrogate(r) && i < len(u) {
			r = utf16.DecodeRune(r, rune(u[i]))
			i++
		}
		out = utf8.AppendRune(out, r)
	}
	clear(u)
	procCoTaskMemFree.Call(uintptr(p))
	return out
}

// utf16Secret converts b to a NUL-terminated UTF-16 buffer; the caller
// wipes it (wipe16).
func utf16Secret(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)+1)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		out = utf16.AppendRune(out, r)
	}
	return append(out, 0)
}

func wipe16(u []uint16) { clear(u) }

func mustGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString("{" + s + "}")
	if err != nil {
		panic(err)
	}
	return g
}

// IIDs (WebView2.h, SDK 1.0.4402.50).
var (
	iidIUnknown              = mustGUID("00000000-0000-0000-C000-000000000046")
	iidEnvCompleted          = mustGUID("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d")
	iidControllerCompleted   = mustGUID("6c4819f3-c9b7-4260-8127-c9f5bde7f68c")
	iidWebResourceRequested  = mustGUID("ab00b74c-15f1-4646-80e8-e76341d25d71")
	iidNavigationStarting    = mustGUID("9adbe429-f36d-432b-9ddc-f8881fbd76e3")
	iidNewWindowRequested    = mustGUID("d4c185fe-c81c-4989-97af-2d3fa7ab5651")
	iidWebMessageReceived    = mustGUID("57213f19-00e6-49fa-8e07-898ea01ecbd2")
	iidPermissionRequested   = mustGUID("15e1c6a3-c72a-4df3-91d7-d097fbec6bfd")
	iidDownloadStarting      = mustGUID("efedc989-c396-41ca-83f7-07f845a55724")
	iidProcessFailed         = mustGUID("79e0aea4-990b-42d9-aa1d-0fcc2e5bc7f1")
	iidSettings8             = mustGUID("9e6b0e8f-86ad-4e81-8147-a9b5edb68650")
	iidWebView2_4            = mustGUID("20d02d59-6df2-42dc-bd06-f98a694b1302")
	iidEnvironment8          = mustGUID("d6eb91dd-c3d2-45e5-bd29-6dc2bc4de9cf")
	webResourceContextAll    = uintptr(0)
	permissionStateDeny      = uintptr(2)
	processKindBrowser       = int32(0)
	processKindRenderer      = int32(1)
	moveFocusReasonProgramme = uintptr(0)
)

// Vtable slots (WebView2.h, SDK 1.0.4402.50).
const (
	envCreateController = 3
	envCreateResponse   = 4

	env8GetProcessInfos = 18

	ctlPutIsVisible = 4
	ctlPutBounds    = 6
	ctlMoveFocus    = 12
	ctlClose        = 24
	ctlGetWebView   = 25

	wvGetSettings            = 3
	wvGetSource              = 4
	wvNavigate               = 5
	wvAddNavigationStarting  = 7
	wvAddFrameNavStarting    = 17
	wvAddPermissionRequested = 23
	wvAddProcessFailed       = 25
	wvPostWebMessageAsJSON   = 32
	wvAddWebMessageReceived  = 34
	wvAddNewWindowRequested  = 44
	wvAddWebResourceReq      = 55
	wvAddWebResourceFilter   = 57
	wv4AddDownloadStarting   = 75

	reqArgsGetRequest  = 3
	reqArgsPutResponse = 5
	reqGetURI          = 3

	navArgsGetURI    = 3
	navArgsPutCancel = 8

	newWinArgsPutHandled = 6

	permArgsPutState = 7

	dlArgsPutCancel = 5

	pfArgsGetKind = 3

	msgArgsGetSource = 3
	msgArgsTryString = 5

	collGetCount = 3
	collGetAt    = 4
	infoGetPID   = 3
	infoGetKind  = 4
)

// comHandler is a Go implementation of a one-method WebView2 handler
// interface (QueryInterface, AddRef, Release, Invoke). Its lifetime is the
// owning View's: it stays in handlers (so the GC keeps it) until the View
// is closed; AddRef and Release are therefore no-ops.
type comHandler struct {
	vtbl   *[4]uintptr
	iid    *windows.GUID
	invoke func(a, b uintptr) uintptr
}

var (
	handlersMu sync.Mutex
	handlers   = map[uintptr]*comHandler{}

	handlerVtbl = [4]uintptr{
		syscall.NewCallback(func(this, riid, ppv uintptr) uintptr {
			h := lookupHandler(this)
			out := (*uintptr)(ptr(ppv))
			iid := (*windows.GUID)(ptr(riid))
			if h != nil && (*iid == iidIUnknown || *iid == *h.iid) {
				*out = this
				return sOK
			}
			*out = 0
			return eNoInterface
		}),
		syscall.NewCallback(func(this uintptr) uintptr { return 1 }),
		syscall.NewCallback(func(this uintptr) uintptr { return 1 }),
		syscall.NewCallback(func(this, a, b uintptr) uintptr {
			if h := lookupHandler(this); h != nil {
				return h.invoke(a, b)
			}
			return sOK
		}),
	}
)

func lookupHandler(this uintptr) *comHandler {
	handlersMu.Lock()
	defer handlersMu.Unlock()
	return handlers[this]
}

// newHandler registers a handler and returns it as a COM pointer, plus its
// key for freeHandlers.
func newHandler(iid *windows.GUID, f func(a, b uintptr) uintptr) (unsafe.Pointer, uintptr) {
	h := &comHandler{vtbl: &handlerVtbl, iid: iid, invoke: f}
	p := unsafe.Pointer(h)
	key := uintptr(p)
	handlersMu.Lock()
	handlers[key] = h
	handlersMu.Unlock()
	return p, key
}

func freeHandlers(keys []uintptr) {
	handlersMu.Lock()
	defer handlersMu.Unlock()
	for _, k := range keys {
		delete(handlers, k)
	}
}
