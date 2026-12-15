//go:build windows

package winhost

import (
	"errors"
	"strings"
)

const (
	modAlt      = 0x1
	modControl  = 0x2
	modShift    = 0x4
	modWin      = 0x8
	modNoRepeat = 0x4000

	hotkeyID = 1
)

var errHotkey = errors.New("a shortcut is one or more of ctrl, shift, alt, win, then a key: a-z, 0-9, f1-f12 or space")

// parseHotkey parses "ctrl+shift+space" into RegisterHotKey modifiers and
// a virtual-key code.
func parseHotkey(s string) (mods, vk uint32, err error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), "+")
	if len(parts) < 2 {
		return 0, 0, errHotkey
	}
	for _, p := range parts[:len(parts)-1] {
		var m uint32
		switch p {
		case "ctrl", "control":
			m = modControl
		case "shift":
			m = modShift
		case "alt":
			m = modAlt
		case "win":
			m = modWin
		default:
			return 0, 0, errHotkey
		}
		if mods&m != 0 {
			return 0, 0, errHotkey
		}
		mods |= m
	}
	key := parts[len(parts)-1]
	switch {
	case key == "space":
		vk = 0x20
	case len(key) == 1 && (key[0] >= 'a' && key[0] <= 'z' || key[0] >= '0' && key[0] <= '9'):
		vk = uint32(strings.ToUpper(key)[0])
	case len(key) >= 2 && key[0] == 'f':
		n := 0
		for _, c := range key[1:] {
			if c < '0' || c > '9' {
				return 0, 0, errHotkey
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 12 {
			return 0, 0, errHotkey
		}
		vk = 0x70 + uint32(n-1)
	default:
		return 0, 0, errHotkey
	}
	return mods | modNoRepeat, vk, nil
}

// registerHotkey registers the quick-access shortcut; if it cannot, Status
// says so and the tray entry keeps working.
func (a *App) registerHotkey() {
	mods, vk, err := parseHotkey(a.cfg.Hotkey)
	if err != nil {
		a.setNote("hotkey", "the shortcut "+a.cfg.Hotkey+" is not valid: "+err.Error())
		return
	}
	if r, _, _ := procRegisterHotKey.Call(uintptr(a.main), hotkeyID, uintptr(mods), uintptr(vk)); r == 0 {
		a.setNote("hotkey", "the shortcut is used by another program; quick access is in the tray menu")
		return
	}
	a.hotkeyOK = true
}

func (a *App) unregisterHotkey() {
	if a.hotkeyOK {
		procUnregisterHotKey.Call(uintptr(a.main), hotkeyID)
		a.hotkeyOK = false
	}
}
