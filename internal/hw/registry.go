package hw

import (
	"errors"
	"fmt"
	"sync"
)

// ErrUnknownBackend: no backend is registered under a slot's backend name
// (e.g. a vault made on another OS, or by a newer coffer).
var ErrUnknownBackend = errors.New("hw: unknown device backend")

var (
	regMu    sync.RWMutex
	registry = map[string]func(dir string) (Backend, error){}
)

// Register makes a backend constructor available under name (the
// Backend.Name it returns). Backend packages register in init. A second
// registration under the same name replaces the first (tests rely on it).
func Register(name string, open func(dir string) (Backend, error)) {
	if name == "" || open == nil {
		panic("hw: Register with an empty name or nil constructor")
	}
	regMu.Lock()
	registry[name] = open
	regMu.Unlock()
}

// Lookup constructs the backend registered under name for data directory
// dir. Open picks the backend by the slot's Backend name, never by the
// caller's default. An unknown name gives an error wrapping
// ErrUnknownBackend that names it; a constructor whose backend reports a
// different Name is refused.
func Lookup(name, dir string) (Backend, error) {
	regMu.RLock()
	open := registry[name]
	regMu.RUnlock()
	if open == nil {
		return nil, fmt.Errorf("%w %q: this build of coffer cannot open it on this machine", ErrUnknownBackend, name)
	}
	be, err := open(dir)
	if err != nil {
		return nil, fmt.Errorf("hw: open device backend %q: %w", name, err)
	}
	if be == nil || be.Name() != name {
		return nil, fmt.Errorf("hw: backend registered as %q reports another name", name)
	}
	return be, nil
}
