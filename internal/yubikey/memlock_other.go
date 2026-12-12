//go:build !linux && !darwin && !windows

package yubikey

import "errors"

// lockMemory is asked to keep a buffer in RAM, so that it can never be swapped
// to disk. This platform has no call for it.
func lockMemory([]byte) error { return errors.New("this platform cannot lock memory") }
