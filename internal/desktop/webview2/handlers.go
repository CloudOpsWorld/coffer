//go:build windows

package webview2

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"coffer/internal/secmem"
)

// installHandlers attaches the request, navigation, window, permission,
// download, failure and message handlers to the current page (desktop spec
// §8.1–§8.3; spike ruling W2b).
func (v *View) installHandlers() error {
	var tok int64
	add := func(obj unsafe.Pointer, slot int, iid *windows.GUID, f func(sender, args uintptr) uintptr) error {
		h, key := newHandler(iid, f)
		v.keys = append(v.keys, key)
		return hr("add handler", call(obj, slot, uintptr(h), uintptr(unsafe.Pointer(&tok))))
	}
	star, _ := windows.UTF16PtrFromString("*")
	// Every request, of any origin and kind, is answered by us.
	if err := hr("AddWebResourceRequestedFilter", call(v.wv, wvAddWebResourceFilter, uintptr(unsafe.Pointer(star)), webResourceContextAll)); err != nil {
		return err
	}
	if err := add(v.wv, wvAddWebResourceReq, &iidWebResourceRequested, v.onResource); err != nil {
		return err
	}
	cancelForeign := func(_, args uintptr) uintptr {
		a := ptr(args)
		var u unsafe.Pointer
		call(a, navArgsGetURI, uintptr(unsafe.Pointer(&u)))
		if !allowedNavigation(coTaskString(u)) {
			call(a, navArgsPutCancel, 1)
		}
		return sOK
	}
	if err := add(v.wv, wvAddNavigationStarting, &iidNavigationStarting, cancelForeign); err != nil {
		return err
	}
	if err := add(v.wv, wvAddFrameNavStarting, &iidNavigationStarting, cancelForeign); err != nil {
		return err
	}
	if err := add(v.wv, wvAddNewWindowRequested, &iidNewWindowRequested, func(_, args uintptr) uintptr {
		call(ptr(args), newWinArgsPutHandled, 1) // handled, with no new window: refused
		return sOK
	}); err != nil {
		return err
	}
	if err := add(v.wv, wvAddPermissionRequested, &iidPermissionRequested, func(_, args uintptr) uintptr {
		call(ptr(args), permArgsPutState, permissionStateDeny)
		return sOK
	}); err != nil {
		return err
	}
	wv4, err := queryInterface(v.wv, &iidWebView2_4)
	if err != nil {
		return err
	}
	err = add(wv4, wv4AddDownloadStarting, &iidDownloadStarting, func(_, args uintptr) uintptr {
		call(ptr(args), dlArgsPutCancel, 1)
		return sOK
	})
	release(wv4)
	if err != nil {
		return err
	}
	if err := add(v.wv, wvAddProcessFailed, &iidProcessFailed, func(_, args uintptr) uintptr {
		var kind int32
		call(ptr(args), pfArgsGetKind, uintptr(unsafe.Pointer(&kind)))
		if v.o.OnProcessFailed != nil {
			v.o.OnProcessFailed(processFailedKind(kind))
		}
		return sOK
	}); err != nil {
		return err
	}
	return add(v.wv, wvAddWebMessageReceived, &iidWebMessageReceived, v.onMessage)
}

// onResource answers one request from the embedded content (respond).
func (v *View) onResource(_, args uintptr) uintptr {
	a := ptr(args)
	var req, u unsafe.Pointer
	if call(a, reqArgsGetRequest, uintptr(unsafe.Pointer(&req))) != sOK {
		return sOK
	}
	call(req, reqGetURI, uintptr(unsafe.Pointer(&u)))
	release(req)
	r := respond(v.o.Content, coTaskString(u))
	var stream uintptr
	if len(r.Body) > 0 {
		stream, _, _ = procSHCreateMemStream.Call(uintptr(unsafe.Pointer(&r.Body[0])), uintptr(len(r.Body)))
	}
	reason, _ := windows.UTF16PtrFromString(r.Reason)
	headers, _ := windows.UTF16PtrFromString(r.Headers)
	var resp unsafe.Pointer
	if call(v.env, envCreateResponse, stream, uintptr(r.Status), uintptr(unsafe.Pointer(reason)), uintptr(unsafe.Pointer(headers)),
		uintptr(unsafe.Pointer(&resp))) == sOK {
		call(a, reqArgsPutResponse, uintptr(resp))
		release(resp)
	}
	release(ptr(stream))
	return sOK
}

// onMessage hands a string message from the top-level page to OnMessage
// and wipes it afterwards. Messages that are not strings are ignored.
func (v *View) onMessage(_, args uintptr) uintptr {
	a := ptr(args)
	var src, m unsafe.Pointer
	call(a, msgArgsGetSource, uintptr(unsafe.Pointer(&src)))
	source := coTaskString(src)
	if call(a, msgArgsTryString, uintptr(unsafe.Pointer(&m))) != sOK || m == nil {
		return sOK
	}
	msg := coTaskSecret(m)
	defer secmem.Wipe(msg)
	v.o.OnMessage(msg, source)
	return sOK
}

// processFailedKinds names COREWEBVIEW2_PROCESS_FAILED_KIND values, in order.
var processFailedKinds = []string{
	"browser-exited", "render-exited", "render-unresponsive", "frame-render-exited", "utility-exited",
	"sandbox-helper-exited", "gpu-exited", "ppapi-plugin-exited", "ppapi-broker-exited", "unknown-exited",
}

func processFailedKind(k int32) string {
	if k >= 0 && int(k) < len(processFailedKinds) {
		return processFailedKinds[k]
	}
	return "unknown-exited"
}
