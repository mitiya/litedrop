//go:build !go1.24

package main

import (
	"context"
	"net"
)

// The Win7 toolchain supports TCP and relays only.
func startPeer(context.Context, string, string, []byte, *iceSignal, bool, func(string, func() (net.Conn, error)), func(string, net.Conn)) {
}
