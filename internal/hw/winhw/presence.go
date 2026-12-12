//go:build windows

package winhw

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"coffer/internal/hw"
	"coffer/internal/secmem"
)

// HelloPresence confirms user presence with a Windows Hello gesture: it
// encrypts a fresh random 32-byte challenge to the per-user presence key
// "coffer-presence-v2" (created on first use) in Go and has Windows Hello
// decrypt it, with gesture caching disabled and the prompt text as the Use
// Context. The check passes only if the decryption equals the challenge.
type HelloPresence struct {
	t   *ncrypt
	dom string
}

// NewHelloPresence returns the Windows Hello presence. It fails with
// hw.ErrUnavailable if the Windows Hello key storage provider cannot be
// opened (opening it never prompts).
func NewHelloPresence() (hw.Presence, error) {
	prov, err := realNCrypt.openProvider()
	if err != nil {
		return nil, mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	realNCrypt.free(prov)
	return newPresence(realNCrypt, presenceKeyName), nil
}

func newPresence(t *ncrypt, dom string) *HelloPresence { return &HelloPresence{t: t, dom: dom} }

// Confirm raises a Windows Hello prompt showing "coffer: <Reason> <Item>
// for <Requester>". A cancelled prompt gives hw.ErrDenied; no usable
// Windows Hello, or any other failure, hw.ErrUnavailable. NCrypt calls
// cannot be cancelled: if ctx ends first, Confirm returns ctx.Err() and
// destroys the prompt's owner window (Windows may then dismiss the
// prompt), but NCryptDecrypt returns only when the user answers or Windows
// times the prompt out. Its result is discarded. Until then later prompts
// wait for it: a Confirm as long as its own ctx allows, a device-key
// operation (Hello.Secret, Enroll, Delete) for promptWait (audit E-04).
func (p *HelloPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	text := promptText(pr)
	select {
	case promptSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	done := make(chan error, 1)
	abandon := make(chan struct{})
	go func() {
		defer releasePrompt()
		done <- p.confirm(text, abandon)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		close(abandon)
		return ctx.Err()
	}
}

func (p *HelloPresence) confirm(text string, abandon <-chan struct{}) error {
	err := p.decryptChallenge(text, abandon)
	var le *hw.LockoutError
	if err == nil || errors.As(err, &le) || errors.Is(err, hw.ErrDenied) || errors.Is(err, hw.ErrUnavailable) {
		return err // a lockout passes through as itself (not "unavailable")
	}
	return fmt.Errorf("%w: %w", hw.ErrUnavailable, err)
}

func (p *HelloPresence) decryptChallenge(text string, abandon <-chan struct{}) error {
	t := p.t
	sid, err := t.userSID()
	if err != nil {
		return err
	}
	prov, err := t.openProvider()
	if err != nil {
		return mapStatus("open the Windows Hello provider", err, hw.ErrUnavailable)
	}
	defer t.free(prov)
	key, err := openOrCreatePresence(t, prov, sid, p.dom, text, abandon)
	if err != nil {
		return err
	}
	defer t.free(key)
	if err := verifyKey(t, key, sid, p.dom, true); err != nil {
		return fmt.Errorf("%w: presence key: %v", hw.ErrUnavailable, err)
	}
	pub, err := publicKey(t, key)
	if err != nil {
		return err
	}
	c := make([]byte, secretLen)
	if _, err := rand.Read(c); err != nil {
		return err
	}
	ct, err := encryptTo(pub, c, usePadding)
	if err != nil {
		return err
	}
	var pt []byte
	err = withPrompt(t, key, text, true, abandon, func() error {
		var err error
		pt, err = t.decrypt(key, ct, usePadding)
		return err
	})
	defer secmem.Wipe(pt)
	if err != nil {
		return mapDecrypt("decrypt with the presence key", usePadding, err, hw.ErrUnavailable)
	}
	if subtle.ConstantTimeCompare(pt, c) != 1 {
		return fmt.Errorf("%w: the presence key decrypted the challenge to a different value", hw.ErrUnavailable)
	}
	return nil
}

// openOrCreatePresence opens the presence key, creating it (a Windows
// Hello prompt) if it does not exist yet.
func openOrCreatePresence(t *ncrypt, prov handle, sid, dom, text string, abandon <-chan struct{}) (handle, error) {
	name := keyName(sid, dom)
	key, err := t.openKey(prov, name, false) // will decrypt
	if err == nil {
		return key, nil
	}
	if !isMissing(err) {
		return 0, mapStatus("open the presence key", err, hw.ErrUnavailable)
	}
	if _, err := createKey(t, dom, text, abandon); err != nil && !errors.Is(err, nteExists) {
		return 0, err
	}
	// Created now, or by a concurrent coffer process (NTE_EXISTS).
	key, err = t.openKey(prov, name, false) // will decrypt
	if err != nil {
		return 0, mapStatus("open the presence key", err, hw.ErrUnavailable)
	}
	return key, nil
}

func isMissing(err error) bool {
	var st secStatus
	return errors.As(err, &st) && (st == nteBadKeyset || st == nteNotFound || st == nteNoKey)
}
