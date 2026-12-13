package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestPCPAssignedPortAndRelease(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(4 * time.Second))
	result := make(chan error, 1)
	go func() {
		var req, del [60]byte
		n, peer, err := server.ReadFromUDP(req[:])
		if err != nil || n != 60 || req[1] != 1 || req[36] != 6 || binary.BigEndian.Uint16(req[40:]) != 1234 {
			result <- fmt.Errorf("bad MAP: %v", err)
			return
		}
		req[1] = 0x81
		binary.BigEndian.PutUint16(req[42:], 4321)
		copy(req[44:], net.ParseIP("192.0.2.1").To16())
		if _, err = server.WriteToUDP(req[:], peer); err != nil {
			result <- err
			return
		}
		n, _, err = server.ReadFromUDP(del[:])
		if err != nil || n != 60 || binary.BigEndian.Uint32(del[4:]) != 0 || !bytes.Equal(del[24:], req[24:]) {
			result <- fmt.Errorf("bad deletion: %v", err)
			return
		}
		result <- nil
	}()
	m, release, err := pcpMap(context.Background(), server.LocalAddr().(*net.UDPAddr), 1234, false)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if m.Addr != "192.0.2.1:4321" {
		t.Fatal(m)
	}
}

func TestPunchFallback(t *testing.T) {
	for _, tcpFirst := range []bool{false, true} {
		var paths directRoutes
		tcp, udp := &transferRoute{name: punchMode}, &transferRoute{name: kcpMode}
		if tcpFirst {
			paths.offer(tcp)
			paths.offer(udp)
		} else {
			paths.offer(udp)
			paths.offer(tcp)
		}
		if paths.current() != tcp {
			t.Fatal("TCP not preferred")
		}
		paths.drop(tcp)
		if paths.current() != udp {
			t.Fatal("lost verified KCP fallback")
		}
		paths.drop(udp)
		if paths.current() != nil {
			t.Fatal("failed paths should yield to base route")
		}
	}
}

func TestLateUpgradeAndFallback(t *testing.T) {
	// Single-worker relay: the next chunk must try direct, then retry on
	// relay at the same offset after a partial response.
	data := bytes.Repeat([]byte{9}, (2<<20)+99)
	sess := Session{Relay: "relay://test/id", File: FileMeta{Name: "test", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}}
	var upgrade directRoutes
	var direct transferRoute
	requests := make(chan string, 8)
	makeRoute := func(name string) transferRoute {
		return transferRoute{name, func() (net.Conn, *bufio.Reader, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				var off, size int
				if _, err := fmt.Fscanf(b, "RANGE %d %d\n", &off, &size); err != nil {
					return
				}
				requests <- fmt.Sprintf("%s:%d", name, off)
				if off == 0 {
					upgrade.offer(&direct)
				}
				fmt.Fprint(b, "OK\n")
				if name == "direct" {
					b.Write([]byte("bad"))
					return
				}
				b.Write(data[off : off+size])
				bufio.NewReader(b).ReadString('\n')
			}()
			return a, bufio.NewReader(a), nil
		}}
	}
	direct = makeRoute("direct")
	base := makeRoute("relay")
	if err := receiveChunksWithResume(sess, filepath.Join(t.TempDir(), "dst"), false, &base, &upgrade); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"relay:0", "direct:2097152", "relay:2097152"} {
		select {
		case got := <-requests:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		default:
			t.Fatalf("missing %s", want)
		}
	}
}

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
