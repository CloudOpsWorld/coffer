package items

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/identity"
)

// frameMax mirrors transport.MaxFrame (items links no network code).
const frameMax = 1 << 20

// TestVersionFitsAFrame (R26): the largest version NewVersion builds
// (MaxContent, MaxShares admins, the longest scope), signed, plus the
// PutVersion envelope (W and an edit approval), fits one frame with
// margin; one byte or one admin more is refused with ErrTooLarge.
func TestVersionFitsAFrame(t *testing.T) {
	// Envelope: 3 length prefixes, W, and an approval of up to 8 KiB.
	const envelope = 3*4 + 256 + 8<<10
	if MaxSignedVersion+envelope > frameMax-32<<10 {
		t.Fatalf("MaxSignedVersion %d + envelope %d leaves under 32 KiB of a %d frame", MaxSignedVersion, envelope, frameMax)
	}
	w := newWorld(t)
	admins := make([]identity.Public, 0, MaxShares+1)
	for len(admins) < MaxShares+1 {
		admins = append(admins, newID(t).Public())
	}
	scope := strings.Repeat("s", maxScope)
	big := make([]byte, MaxContent)
	ver, err := NewVersion(testTeam, testItem, scope, 1, TierStandard, big, admins[:MaxShares], w.sa)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ver.Sign(w.sa)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Marshal()); n > MaxSignedVersion {
		t.Fatalf("largest version encodes to %d > MaxSignedVersion %d", n, MaxSignedVersion)
	}
	if _, err := UnmarshalVersion(s.Body); err != nil {
		t.Fatal(err)
	}
	if _, err := NewVersion(testTeam, testItem, "ops", 1, TierStandard, make([]byte, MaxContent+1), admins[:1], w.sa); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("content over MaxContent: %v", err)
	}
	if _, err := NewVersion(testTeam, testItem, "ops", 1, TierStandard, []byte("x"), admins, w.sa); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("more than MaxShares admins: %v", err)
	}
}
