//go:build !linux

package cli

// defaultAskPIN: no presence PIN on this OS (`coffer device pin` says so).
var defaultAskPIN func(prompt string) ([]byte, error)

const presenceSetupHint = ""
