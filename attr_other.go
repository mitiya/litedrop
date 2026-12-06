//go:build !windows
// +build !windows

package main

import "os"

func isSystemHidden(info os.FileInfo) bool { return false }
