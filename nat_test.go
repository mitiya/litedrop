package main

import "testing"

// TestKeepRoutableMappings: a gateway may report a LAN address as the
// "external" one of a port mapping (Mikrotik does it for its LAN-side UPnP
// service). Such links are unreachable from outside, so they must not be
// advertised, while a CGNAT WAN address still must be.
func TestKeepRoutableMappings(t *testing.T) {
	in := []portMapping{
		{Addr: "192.168.0.1:23456", Via: "upnp"},
		{Addr: "192.0.2.10:23456", Via: "upnp"},
		{Addr: "100.64.0.1:23456", Via: "upnp"},
		{Addr: "127.0.0.1:23456", Via: "nat-pmp"},
		{Addr: "10.0.0.1:23456", Via: "nat-pmp"},
		{Addr: "[::1]:23456", Via: "nat-pmp"},
		{Addr: "garbage", Via: "upnp"},
	}
	want := []string{"192.0.2.10:23456", "100.64.0.1:23456"}
	got := keepRoutableMappings(in, false)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i].Addr != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
