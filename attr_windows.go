//go:build windows
// +build windows

package main

import (
	"os"
	"syscall"
)

// isSystemHidden reports entries with both the Hidden and System attributes —
// OS-owned items in a drive root, not user data.
func isSystemHidden(info os.FileInfo) bool {
	a, ok := info.Sys().(*syscall.Win32FileAttributeData)
	const hs = syscall.FILE_ATTRIBUTE_HIDDEN | syscall.FILE_ATTRIBUTE_SYSTEM
	return ok && a.FileAttributes&hs == hs
}
