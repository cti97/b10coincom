//go:build !unix

package main

// installGoroutineDump is a no-op where SIGUSR1 does not exist (Windows).
// The node still runs; it just cannot be asked for a stack dump this way.
func installGoroutineDump() {}
