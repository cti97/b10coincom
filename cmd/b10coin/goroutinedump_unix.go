// SIGUSR1: dump every goroutine, keep running.
//
// The audit of the 2026-11-30 stalls (F-5) needed exactly this and had no way
// to get it. A node that stops committing can be in one of two very different
// states - frames not arriving, or frames arriving and a send path stuck
// inside the process - and they look identical from outside. A goroutine dump
// separates them; restarting to reproduce destroys the evidence, which is why
// the watchdog's restart was the audit's last resort rather than its first
// diagnostic.
//
// kill -USR1 <pid> is all an operator needs, and the node keeps running.
//
// This half is Unix-only: Windows has no SIGUSR1, and a build-tagged stub in
// goroutinedump_other.go keeps `go build ./...` honest on every target CI
// compiles.
//go:build unix

package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime/pprof"
	"sync"
	"syscall"
	"time"
)

var goroutineDumpOnce sync.Once

// installGoroutineDump arranges for SIGUSR1 to write every goroutine's stack to
// stderr (which launchd and systemd both capture to the node's log) and return
// to normal operation. It is idempotent: whichever command path installs it
// first wins, and a second call is a no-op.
func installGoroutineDump() {
	goroutineDumpOnce.Do(func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR1)
		go func() {
			for range ch {
				// "goroutine" with debug=2 is the same trace a panic prints:
				// every goroutine, its stack, and the arguments in hex.
				fmt.Fprintf(os.Stderr, "\n=== b10coin: goroutine dump requested at %s (pid %d) ===\n",
					time.Now().Format(time.RFC3339), os.Getpid())
				_ = pprof.Lookup("goroutine").WriteTo(os.Stderr, 2)
				fmt.Fprintln(os.Stderr, "=== b10coin: end of goroutine dump ===")
			}
		}()
	})
}
