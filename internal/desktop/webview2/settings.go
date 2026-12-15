//go:build windows

package webview2

import (
	"fmt"
	"unsafe"
)

// setting is one ICoreWebView2Settings8 boolean, by its get_ and put_
// slots (WebView2.h, SDK 1.0.4402.50).
type setting struct {
	name     string
	get, put int
}

// lockdownSettings are turned off on every view (desktop spec §8.3; spike
// ruling W2). Scripts and web messages stay on: the page needs them.
var lockdownSettings = []setting{
	{"DefaultScriptDialogs", 7, 8},
	{"StatusBar", 9, 10},
	{"DevTools", 11, 12},
	{"DefaultContextMenus", 13, 14},
	{"HostObjects", 15, 16},
	{"ZoomControl", 17, 18},
	{"BuiltInErrorPage", 19, 20},
	{"BrowserAcceleratorKeys", 23, 24},
	{"PasswordAutosave", 25, 26},
	{"GeneralAutofill", 27, 28},
	{"PinchZoom", 29, 30},
	{"SwipeNavigation", 31, 32},
	{"ReputationChecking", 35, 36},
}

// lockdown turns every lockdown setting off and reads each back; any
// failure is an error (the view must not start half locked).
func (v *View) lockdown() error {
	s8, err := v.settings8()
	if err != nil {
		return err
	}
	defer release(s8)
	for _, s := range lockdownSettings {
		if err := hr("put_"+s.name, call(s8, s.put, 0)); err != nil {
			return err
		}
		var on int32 = 1
		if err := hr("get_"+s.name, call(s8, s.get, uintptr(unsafe.Pointer(&on)))); err != nil {
			return err
		}
		if on != 0 {
			return fmt.Errorf("webview2: setting %s is still on after turning it off", s.name)
		}
	}
	return nil
}

// lockdownState reads every lockdown setting: name → on (tests).
func (v *View) lockdownState() (map[string]bool, error) {
	s8, err := v.settings8()
	if err != nil {
		return nil, err
	}
	defer release(s8)
	st := map[string]bool{}
	for _, s := range lockdownSettings {
		var on int32 = 1
		if err := hr("get_"+s.name, call(s8, s.get, uintptr(unsafe.Pointer(&on)))); err != nil {
			return nil, err
		}
		st[s.name] = on != 0
	}
	return st, nil
}

func (v *View) settings8() (unsafe.Pointer, error) {
	var s unsafe.Pointer
	if err := hr("get_Settings", call(v.wv, wvGetSettings, uintptr(unsafe.Pointer(&s)))); err != nil {
		return nil, err
	}
	defer release(s)
	return queryInterface(s, &iidSettings8)
}
