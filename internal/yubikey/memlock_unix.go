//go:build linux || darwin

package yubikey

import "syscall"

// lockMemory keeps a buffer in RAM, so that it can never be swapped to disk.
func lockMemory(b []byte) error { return syscall.Mlock(b) }
