// Command coffer is a local credential vault and SSH agent.
package main

import (
	"os"

	"coffer/internal/cli"

	"coffer/internal/hw/platform"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// backends supplies the hardware selection; test-hook builds (testhooks.go,
// build tag testhooks) replace it. Release builds always use
// platform.Select (Windows Hello / TPM / Secure Enclave where available,
// each falling back to package soft).
var backends = platform.Select

// pipedSecrets lets passphrases and confirmations come from a non-terminal
// stdin. Only test-hook builds set it.
var pipedSecrets = false

func main() {
	args := os.Args[1:]
	env := cli.DefaultEnv(Version, backends, pipedSecrets)
	os.Exit(runMain(args, func() int { return cli.Run(args, env) }))
}
