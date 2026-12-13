//go:build go1.24

package main

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

func TestTCPBinding(t *testing.T) {
	for _, tc := range []struct {
		ip      string
		wrongID bool
		want    string
	}{
		{"192.0.2.1", false, "192.0.2.1:50234"},
		{"192.0.2.1", true, ""},
		{"192.168.1.1", false, ""},
		{"100.64.1.1", false, ""},
	} {
		c, s := net.Pipe()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			defer s.Close()
			var req [20]byte
			if _, err := io.ReadFull(s, req[:]); err != nil {
				return
			}
			var id [12]byte
			copy(id[:], req[8:])
			if tc.wrongID {
				id[0] ^= 1
			}
			msg := stun.MustBuild(stun.BindingSuccess, stun.NewTransactionIDSetter(id), stun.XORMappedAddress{IP: net.ParseIP(tc.ip), Port: 50234})
			for i := range msg.Raw {
				if _, err := s.Write(msg.Raw[i : i+1]); err != nil {
					return
				}
			}
		}()
		got, err := tcpBinding(c)
		c.Close()
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Fatalf("%+v: %q, %v", tc, got, err)
		}
	}
}

func TestPunchRejectsReflectedProof(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	go func() {
		defer s.Close()
		var proof [32]byte
		if _, err := io.ReadFull(s, proof[:]); err == nil {
			s.Write(proof[:])
		}
	}()
	if punchHello(c, make([]byte, 32), "local", "peer") == nil {
		t.Fatal("accepted own proof")
	}
}
