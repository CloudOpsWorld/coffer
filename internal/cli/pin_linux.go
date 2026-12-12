//go:build linux

package cli

import "coffer/internal/hw/linuxhw"

// defaultAskPIN asks for the presence PIN with pinentry.
var defaultAskPIN = linuxhw.PinentryAsk

// presenceSetupHint completes noPresenceMsg on Linux.
const presenceSetupHint = " To let a detached agent ask, enroll a fingerprint (fprintd-enroll) or set a presence " +
	"PIN with `coffer device pin` (needs the TPM; run it with `coffer agent` open in a terminal)."
