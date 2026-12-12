//go:build linux

package linuxhw

import (
	"context"
	"errors"
	"fmt"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/hw"
)

// fprintd (net.reactivated.Fprint) names.
const (
	fprintName    = "net.reactivated.Fprint"
	fprintManager = "/net/reactivated/Fprint/Manager"
	fprintMgrIfc  = "net.reactivated.Fprint.Manager"
	fprintDevIfc  = "net.reactivated.Fprint.Device"
)

const (
	verifyTimeout = 60 * time.Second // the brief's wait for VerifyStatus
	callTimeout   = 10 * time.Second // each fprintd / logind method call
)

type fprintdPresence struct {
	sys     *dbus.Conn
	timeout time.Duration
}

// NewFprintdPresence returns a Presence that asks for a fingerprint
// through fprintd on the system bus sys.
//
// It is used only when coffer's logind session (see ownSession: the
// agent's own session, or its user's display session) is Active, not
// Remote and of type x11, wayland or tty; otherwise Confirm returns
// hw.ErrUnavailable so the caller falls back to the presence PIN. polkit
// lets fprintd verify only for such sessions anyway.
//
// Flow: GetDefaultDevice, Claim(""), VerifyStart("any"), wait up to 60 s
// for VerifyStatus, then VerifyStop and Release on every path. Results:
// verify-match is presence; verify-no-match and the timeout are
// hw.ErrDenied; no device, no enrolled finger, a busy or disconnected
// reader are hw.ErrUnavailable. VerifyStatus is accepted only from the
// unique name that owns net.reactivated.Fprint and only for the claimed
// device: any bus peer can emit a look-alike "verify-match" signal. It
// must also have been received after the reply to our VerifyStart, so a
// stale result already in flight is never taken for ours.
//
// fprintd shows no text, so the prompt (cleaned like every prompt) is not
// displayed: the fingerprint confirms presence, not which item.
func NewFprintdPresence(sys *dbus.Conn) hw.Presence {
	return &fprintdPresence{sys: sys, timeout: verifyTimeout}
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: fprintd: %s", hw.ErrUnavailable, fmt.Sprintf(format, a...))
}

func (f *fprintdPresence) call(ctx context.Context, dest string, path dbus.ObjectPath, iface, method string, args ...any) ([]any, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return f.sys.CallContext(ctx, dest, string(path), iface, method, args...)
}

// cleanup runs a best-effort call that must happen even when ctx is done.
func (f *fprintdPresence) cleanup(dest string, path dbus.ObjectPath, method string) {
	f.call(context.Background(), dest, path, fprintDevIfc, method)
}

func (f *fprintdPresence) Confirm(ctx context.Context, p hw.Prompt) error {
	_ = hw.SanitizePrompt(p, hw.CleanText) // not shown: fprintd has no text
	if f.sys == nil {
		return unavailable("no system bus")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Gate: only the active local session.
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	lo, err := f.sys.GetNameOwner(cctx, login1Name)
	if err != nil {
		return unavailable("logind: %v", err)
	}
	sess, err := ownSession(cctx, f.sys, lo)
	if err != nil {
		return unavailable("%v", err)
	}
	si, err := sessionProps(cctx, f.sys, lo, sess)
	if err != nil {
		return unavailable("logind session: %v", err)
	}
	if !si.localActive() {
		return unavailable("session %s is not the active local session (active=%v remote=%v type=%q)", si.Path, si.Active, si.Remote, si.Type)
	}

	// The well-known name here may start fprintd (bus activation).
	body, err := f.call(ctx, fprintName, fprintManager, fprintMgrIfc, "GetDefaultDevice")
	if err != nil {
		return fprintErr("GetDefaultDevice", err)
	}
	dev, ok := one[dbus.ObjectPath](body)
	if !ok {
		return unavailable("GetDefaultDevice returned %v", body)
	}
	octx, ocancel := context.WithTimeout(ctx, callTimeout)
	defer ocancel()
	owner, err := f.sys.GetNameOwner(octx, fprintName)
	if err != nil {
		return unavailable("%v", err)
	}

	// Subscribe before VerifyStart so a fast result is not missed.
	sigs, err := f.sys.Subscribe("type='signal',sender='" + owner + "',interface='" + fprintDevIfc +
		"',member='VerifyStatus',path='" + string(dev) + "'")
	if err != nil {
		return unavailable("%v", err)
	}
	defer f.sys.Unsubscribe(sigs)

	if _, err := f.call(ctx, owner, dev, fprintDevIfc, "Claim", ""); err != nil {
		return fprintErr("Claim", err)
	}
	defer f.cleanup(owner, dev, "Release")
	// Only VerifyStatus received after VerifyStart's reply is ours. A
	// peer's messages arrive in the order it sent them, so a signal
	// received before that reply (e.g. the end of another client's
	// verification on this reader) was sent before fprintd started ours.
	// The connection numbers messages in receive order (Signal.Seq).
	vctx, vcancel := context.WithTimeout(ctx, callTimeout)
	defer vcancel()
	_, started, err := f.sys.CallContextSeq(vctx, owner, string(dev), fprintDevIfc, "VerifyStart", "any")
	if err != nil {
		return fprintErr("VerifyStart", err)
	}
	defer f.cleanup(owner, dev, "VerifyStop")

	timer := time.NewTimer(f.timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("%w: no fingerprint within %s", hw.ErrDenied, f.timeout)
		case s, ok := <-sigs:
			if !ok {
				return unavailable("system bus closed")
			}
			if s.Seq <= started {
				continue // sent before our VerifyStart: stale
			}
			if s.Sender != owner || s.Path != dev || s.Interface != fprintDevIfc || s.Member != "VerifyStatus" || len(s.Body) != 2 {
				continue // not from fprintd's owner: ignored
			}
			result, ok1 := s.Body[0].(string)
			done, ok2 := s.Body[1].(bool)
			if !ok1 || !ok2 {
				continue
			}
			switch result {
			case "verify-match":
				return nil
			case "verify-no-match":
				return fmt.Errorf("%w: fingerprint did not match", hw.ErrDenied)
			case "verify-disconnected", "verify-unknown-error":
				return unavailable("%s", result)
			}
			if done {
				return fmt.Errorf("%w: fingerprint verification ended: %s", hw.ErrDenied, result)
			}
			// verify-retry-scan, -swipe-too-short, -finger-not-centered,
			// -remove-and-retry: keep waiting.
		}
	}
}

// fprintErr maps a failed fprintd call: everything is "unavailable" (no
// reader, no enrolled finger, busy, not permitted), so the caller falls
// back to the PIN; a cancelled context stays itself.
func fprintErr(op string, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	var de *dbus.Error
	if errors.As(err, &de) {
		switch de.Name {
		case "net.reactivated.Fprint.Error.NoSuchDevice":
			return unavailable("no fingerprint reader")
		case "net.reactivated.Fprint.Error.NoEnrolledPrints":
			return unavailable("no enrolled fingerprint (run fprintd-enroll)")
		}
	}
	return unavailable("%s: %v", op, err)
}
