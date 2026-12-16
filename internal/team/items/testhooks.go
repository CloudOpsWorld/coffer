//go:build testhooks

package items

import (
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// SealRewrap is sealRewrap for tests of other packages (testhooks builds
// only): it seals any share, so a test can play a member that re-wraps
// wrong shares (T8-3). It is not in the production API.
func SealRewrap(ver Version, g Grant, approver [32]byte, to groupkey.Key, share []byte, me *identity.Identity) (wire.Signed, error) {
	return sealRewrap(ver, g, approver, to, share, me)
}
