//go:build go1.24

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/pion/stun/v3"
	"github.com/xtaci/smux"
)

// Keep the STUN connection open until the peer dial has bound the same
// source port. There is no listener: both endpoints actively open TCP.
type tcpMapping struct {
	net.Conn
	addr string
}

func reusePort(_, _ string, raw syscall.RawConn) error {
	var err error
	if e := raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(socketFD(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); e != nil {
		return e
	}
	return err
}

func publicEndpoint(s string) bool {
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Port() >= 1024 && a.Addr().Is4() && a.Addr().IsGlobalUnicast() &&
		!a.Addr().IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a.Addr())
}

func tcpBinding(c io.ReadWriter) (string, error) {
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		return "", err
	}
	if _, err = c.Write(req.Raw); err != nil {
		return "", err
	}
	// TCP can split a STUN message across arbitrary reads.
	var frame [4096]byte
	if _, err = io.ReadFull(c, frame[:20]); err != nil {
		return "", err
	}
	n := 20 + int(binary.BigEndian.Uint16(frame[2:4]))
	if n > len(frame) || n%4 != 0 {
		return "", fmt.Errorf("invalid STUN length %d", n)
	}
	if _, err = io.ReadFull(c, frame[20:n]); err != nil {
		return "", err
	}
	res := &stun.Message{Raw: frame[:n]}
	if err = res.Decode(); err != nil {
		return "", err
	}
	if res.Type != stun.BindingSuccess || res.TransactionID != req.TransactionID {
		return "", fmt.Errorf("unexpected STUN response")
	}
	var addr stun.XORMappedAddress
	if err = addr.GetFrom(res); err != nil {
		return "", err
	}
	if !publicEndpoint(addr.String()) {
		return "", fmt.Errorf("no public TCP endpoint")
	}
	return addr.String(), nil
}

func gatherTCP(ctx context.Context, debug bool) *tcpMapping {
	d := net.Dialer{Control: reusePort}
	for _, host := range []string{"stun.nextcloud.com:3478", "stun.relay.metered.ca:80"} {
		if ctx.Err() != nil {
			break
		}
		try, cancel := context.WithTimeout(ctx, 1100*time.Millisecond)
		c, err := dialContextFallback(try, &d, "tcp4", host)
		if err == nil {
			deadline, _ := try.Deadline()
			c.SetDeadline(deadline)
			var addr string
			addr, err = tcpBinding(c)
			if err == nil {
				cancel()
				if debug {
					log.Printf("[tcp-punch] %v -> %s via %s", c.LocalAddr(), addr, host)
				}
				return &tcpMapping{c, addr}
			}
			c.Close()
		}
		cancel()
		if debug {
			log.Printf("[tcp-punch] %s: %v", host, err)
		}
	}
	return nil
}

// Authenticate the raw connection before exchanging smux frames. The ICE
// credentials are fresh for each offer/answer and sent only inside secretbox.
func punchHello(c net.Conn, key []byte, local, remote string) error {
	proof := func(from, to string) []byte {
		h := hmac.New(sha256.New, key)
		fmt.Fprintf(h, "litedrop:tcp-punch:%d:%s%s", len(from), from, to)
		return h.Sum(nil)
	}
	if local == remote || local == "" || remote == "" {
		return fmt.Errorf("invalid punch credentials")
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write(proof(local, remote)); err != nil {
		return err
	}
	var response [32]byte
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return err
	}
	if !hmac.Equal(response[:], proof(remote, local)) {
		return fmt.Errorf("TCP peer proof mismatch")
	}
	return c.SetDeadline(time.Time{})
}

func punchTCP(parent context.Context, mapping *tcpMapping, local, remote *iceSignal, key []byte, server bool) (*smux.Session, error) {
	defer mapping.Close()
	if !publicEndpoint(remote.TCP) {
		return nil, fmt.Errorf("invalid peer TCP endpoint")
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	d := net.Dialer{Control: reusePort, LocalAddr: mapping.LocalAddr()}
	c, err := d.DialContext(ctx, "tcp4", remote.TCP)
	if err != nil {
		return nil, err
	}
	tuneTCP(c)
	if err = punchHello(c, key, local.Password, remote.Password); err != nil {
		c.Close()
		return nil, err
	}
	start := smux.Client
	if server {
		start = smux.Server
	}
	m, err := start(c, nil)
	if err != nil {
		c.Close()
	}
	return m, err
}
