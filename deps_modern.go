//go:build go1.24

package main

import (
	"github.com/nbd-wtf/go-nostr"
	synnat "github.com/syncthing/syncthing/lib/nat"
)

var newNostrPool = nostr.NewSimplePool
var externalIPv4 = synnat.Device.GetExternalIPv4Address

func supportsIPv4(d synnat.Device) bool { return d.SupportsIPVersion(synnat.IPv4Only) }
