//go:build windows

package yubikey

import (
	"fmt"
	"syscall"
	"unsafe"
)

var virtualLock = syscall.NewLazyDLL("kernel32.dll").NewProc("VirtualLock")

// lockMemory keeps a buffer in RAM, so that it can never be swapped to disk.
func lockMemory(b []byte) error {
	ret, _, err := virtualLock.Call(uintptr(unsafe.Pointer(unsafe.SliceData(b))), uintptr(len(b)))
	if ret == 0 {
		return fmt.Errorf("VirtualLock: %w", err)
	}
	return nil
}
