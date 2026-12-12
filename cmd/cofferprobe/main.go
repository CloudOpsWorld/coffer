//go:build realhw

// Command cofferprobe is the Plan 2 Task 1 hardware spike. It asks the real
// TPM (through TBS) and Windows Hello (through NCrypt and the Microsoft
// Passport key storage provider) the questions recorded in
// docs/superpowers/research/2026-12-12-windows-hw-spike.md and prints every
// result, including raw TBS and TPM response codes.
//
// Safety rules (global constraints, R21):
//   - It never sends a non-empty or guessed authorization value. Owner and
//     endorsement steps run only when TPMA_PERMANENT says that hierarchy's
//     auth is empty, so there is no wrong-auth attempt and no DA-lockout risk.
//   - Everything it creates (transient TPM objects, the test NV index, the
//     coffer-probe- NGC key) it removes in the same run: through deferred
//     cleanups, on error paths and on Ctrl-C.
//   - It deletes only what it created: the NV index only if this run defined
//     it and its public area still matches the probe template; the NGC key
//     only through the handle it created, after checking the name prefix.
//   - -cleanup removes leftovers of an interrupted earlier run, under the
//     same checks.
//
// It is built only with -tags realhw and is never run by tests.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
)

type options struct {
	skipHello bool   // skip the Windows Hello (NGC) part: no OS prompt
	skipTPM   bool   // skip the TPM part
	readOnly  bool   // TPM: only the read-only steps (no CreatePrimary, no NV)
	cleanup   bool   // only remove leftovers of an earlier interrupted run
	hwnd      string // Hello prompt parent: "foreground" or "console"
}

// leftover is set when a cleanup could not remove something the probe
// created; the process then exits non-zero and says how to clean up.
var leftover atomic.Bool

func reportLeftover(what string) {
	leftover.Store(true)
	fmt.Printf("  LEFTOVER: %s; run \"cofferprobe -cleanup\" (from an ELEVATED terminal if this run was not elevated)\n", what)
}

// cleanups is a LIFO stack of undo actions. Each runs at most once, whether
// reached through the normal deferred path or the Ctrl-C handler.
type cleanups struct {
	mu  sync.Mutex
	fns []cleanupFn
}

type cleanupFn struct {
	name string
	once *sync.Once
	fn   func()
}

// push registers fn and returns a function that runs it now (at most once
// overall); later runAll calls skip it.
func (c *cleanups) push(name string, fn func()) func() {
	e := cleanupFn{name: name, once: new(sync.Once), fn: fn}
	c.mu.Lock()
	c.fns = append(c.fns, e)
	c.mu.Unlock()
	return func() { e.once.Do(e.fn) }
}

func (c *cleanups) runAll() {
	c.mu.Lock()
	fns := c.fns
	c.fns = nil
	c.mu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		e := fns[i]
		e.once.Do(func() {
			fmt.Printf("cleanup: %s\n", e.name)
			e.fn()
		})
	}
}

var undo cleanups

func main() {
	var o options
	flag.BoolVar(&o.skipHello, "skip-hello", false, "skip the Windows Hello / NGC part (no Hello prompt)")
	flag.BoolVar(&o.skipTPM, "skip-tpm", false, "skip the TPM part")
	flag.BoolVar(&o.readOnly, "tpm-read-only", false, "TPM part: read-only steps only (no CreatePrimary, no NV define)")
	flag.BoolVar(&o.cleanup, "cleanup", false, "only remove leftovers (probe NV index, coffer-probe- NGC keys) of an interrupted run or a LEFTOVER line")
	flag.StringVar(&o.hwnd, "hwnd", "foreground", "parent window for the Hello prompt: foreground or console")
	flag.Parse()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		fmt.Println("\ninterrupted: running cleanups before exit")
		undo.runAll()
		if leftover.Load() {
			fmt.Println("cofferprobe: something was left behind, see LEFTOVER above")
		}
		os.Exit(130)
	}()

	code := runProbe(o)
	undo.runAll()
	if leftover.Load() {
		fmt.Println("cofferprobe: something was left behind, see LEFTOVER above")
		code = 3
	}
	os.Exit(code)
}
