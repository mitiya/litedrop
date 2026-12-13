//go:build go1.24

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/ice/v4"
)

// Two real ICE endpoints on this host; no public STUN or Nostr dependency.
func TestICEKCPTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	agent := func() (*ice.Agent, *iceSignal) {
		a, err := ice.NewAgent(&ice.AgentConfig{NetworkTypes: []ice.NetworkType{ice.NetworkTypeUDP4}, CandidateTypes: []ice.CandidateType{ice.CandidateTypeHost}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		s, err := gatherICE(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return a, s
	}
	a, offer := agent()
	b, answer := agent()
	key := bytes.Repeat([]byte{7}, 32)
	data := bytes.Repeat([]byte("litedrop!"), 300000)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	fm := FileMeta{Name: "dst", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	errs := make(chan error, 3)
	go func() {
		c, err := connectICE(ctx, b, offer, true)
		if err != nil {
			errs <- err
			return
		}
		m, err := udpMux(c, key, offer.User, answer.User, true, false)
		if err != nil {
			errs <- err
			return
		}
		context.AfterFunc(ctx, func() { m.Close() })
		for i := 0; i < 3; i++ {
			stream, err := m.AcceptStream()
			if err != nil {
				errs <- err
				return
			}
			go func() {
				defer stream.Close()
				br := bufio.NewReader(stream)
				line, err := br.ReadString('\n')
				if err != nil || strings.TrimSpace(line) != authLine("test") {
					errs <- fmt.Errorf("auth: %v", err)
					return
				}
				sc, err := newSecureConn(stream, br, key, true)
				if err != nil {
					errs <- err
					return
				}
				serveRanges(acceptedConn{conn: sc, reader: bufio.NewReader(sc)}, src, fm, nil, nil, func(int64) {}, false)
				errs <- nil
			}()
		}
	}()
	c, err := connectICE(ctx, a, answer, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := udpMux(c, key, offer.User, answer.User, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	context.AfterFunc(ctx, func() { m.Close() })
	route := &transferRoute{"ICE/KCP", func() (net.Conn, *bufio.Reader, error) {
		s, err := m.OpenStream()
		if err != nil {
			return nil, nil, err
		}
		sc, err := clientStream(s, "test", key)
		return sc, bufio.NewReader(sc), err
	}}
	sc, _, err := route.dial()
	if err != nil {
		t.Fatal(err)
	}
	if err := probeRange(sc); err != nil {
		t.Fatal(err)
	}
	if err := receiveChunksWithResume(Session{File: fm}, filepath.Join(dir, "dst"), false, route, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
