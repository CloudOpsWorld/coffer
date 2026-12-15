package bridge

import (
	"errors"

	"coffer/internal/agent"
)

const (
	codeBadRequest = "bad-request"
	codeError      = "error"
)

// codes maps the agent's errors to the codes the page acts on, in order.
var codes = []struct {
	err  error
	code string
}{
	{agent.ErrLocked, "locked"},
	{agent.ErrDenied, "denied"},
	{agent.ErrPresenceUnavailable, "presence-unavailable"},
	{agent.ErrLockedOut, "locked-out"},
	{agent.ErrDeviceUnavailable, "device-unavailable"},
	{agent.ErrLockPasswordRequired, "lock-password-required"},
	{agent.ErrWrongLockPassword, "wrong-lock-password"},
	{agent.ErrItemLocked, "item-locked"},
	{agent.ErrNotFound, "not-found"},
	{agent.ErrConflict, "conflict"},
	{agent.ErrBusy, "busy"},
	{agent.ErrLogStalled, "busy"},
	{agent.ErrAuditTampered, "audit-tampered"},
	{agent.ErrBadRequest, codeBadRequest},
	{agent.ErrWrongPassphrase, "wrong-passphrase"},
}

func code(err error) string {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return codeError
}
