// Command coffer is a local credential vault and SSH agent.
package main

import (
	"os"

	"coffer/internal/cli"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// backends supplies the device backends; test-hook builds (testhooks.go,
// build tag testhooks) replace it. Release builds always use soft.Default.
var backends = func(dir string) (hw.Backend, hw.Presence, hw.Counter) { return soft.Default(dir) }

// pipedSecrets lets passphrases and confirmations come from a non-terminal
// stdin. Only test-hook builds set it.
var pipedSecrets = false

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.DefaultEnv(Version, backends, pipedSecrets)))
}
