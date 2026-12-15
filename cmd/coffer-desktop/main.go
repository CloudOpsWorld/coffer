// Command coffer-desktop is coffer's desktop app: a window onto the vault
// that the coffer agent serves (desktop spec). It holds no key and decides
// no access; every operation goes to the agent.
package main

import (
	"flag"
	"fmt"
	"os"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// options are the command-line settings.
type options struct {
	hidden bool
	hotkey string
}

func parseFlags(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("coffer-desktop", flag.ContinueOnError)
	fs.BoolVar(&o.hidden, "hidden", false, "start in the tray")
	fs.StringVar(&o.hotkey, "hotkey", "ctrl+shift+space", "the quick-access shortcut")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return o, nil
}

func main() {
	o, err := parseFlags(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "coffer-desktop:", err)
		os.Exit(1)
	}
}
