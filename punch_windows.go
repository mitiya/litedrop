//go:build go1.24

package main

import "syscall"

type socketFD = syscall.Handle
