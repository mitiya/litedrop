package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"
)

// RFC 6887 MAP, no options. Keep the nonce and the assigned endpoint for
// renewals and deletion; the gateway may choose a different external port.
func pcpMap(ctx context.Context, server *net.UDPAddr, port int, debug bool) (portMapping, func(), error) {
	var req [60]byte
	req[0], req[1], req[36] = 2, 1, 6 // PCP v2, MAP, TCP
	binary.BigEndian.PutUint16(req[40:], uint16(port))
	copy(req[42:44], req[40:42])
	if _, err := rand.Read(req[24:36]); err != nil {
		return portMapping{}, nil, err
	}
	exchange := func(lifetime uint32) (uint32, error) {
		c, err := net.DialUDP("udp", nil, server)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		copy(req[8:24], c.LocalAddr().(*net.UDPAddr).IP.To16())
		binary.BigEndian.PutUint32(req[4:], lifetime)
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err = c.Write(req[:]); err != nil || lifetime == 0 {
			return 0, err
		}
		var reply [1100]byte
		n, err := c.Read(reply[:])
		if err != nil {
			return 0, err
		}
		ttl := binary.BigEndian.Uint32(reply[4:])
		if n < 60 || reply[0] != 2 || reply[1] != 0x81 || reply[3] != 0 || ttl == 0 ||
			!bytes.Equal(req[24:42], reply[24:42]) || binary.BigEndian.Uint16(reply[42:]) == 0 {
			return 0, fmt.Errorf("invalid PCP MAP response or unsupported gateway (result %d)", reply[3])
		}
		copy(req[42:], reply[42:60])
		return ttl, nil
	}
	ttl, err := exchange(3600)
	if err != nil {
		return portMapping{}, nil, err
	}
	addr := (&net.TCPAddr{IP: net.IP(req[44:]), Port: int(binary.BigEndian.Uint16(req[42:]))}).String()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				_, _ = exchange(0)
				return
			case <-time.After(time.Duration(ttl) * time.Second / 2):
				if next, err := exchange(3600); err == nil {
					ttl = next
				} else if debug {
					log.Printf("[pcp] refresh: %v", err)
				}
			}
		}
	}()
	return portMapping{Addr: addr, Via: "pcp", Note: "pcp -> " + addr}, func() { cancel(); <-done }, nil
}
