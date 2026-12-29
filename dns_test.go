package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func setupDNSGlobals(t *testing.T) {
	t.Helper()
	oldSys := dnsSystemLookup
	oldServers := dnsFallbackServers
	oldDoH := dnsDoHURL
	oldGrace := dnsSystemGrace
	oldSeed := dnsSeedIPs
	reset := func() {
		dnsSystemLookup = oldSys
		dnsFallbackServers = oldServers
		dnsDoHURL = oldDoH
		dnsSystemGrace = oldGrace
		dnsSeedIPs = oldSeed
		dnsMu.Lock()
		dnsCache = map[string]dnsCacheEntry{}
		dnsNotice = ""
		dnsMu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func startFakeDNS(t *testing.T, handler func(dnsmessage.Message) (dnsmessage.Message, bool)) (string, *int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake dns listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var count int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			atomic.AddInt32(&count, 1)
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			resp, ok := handler(req)
			if !ok {
				continue
			}
			resp.Header.ID = req.Header.ID
			resp.Header.Response = true
			resp.Header.RecursionDesired = req.Header.RecursionDesired
			resp.Header.RecursionAvailable = true
			if len(resp.Questions) == 0 {
				resp.Questions = req.Questions
			}
			out, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String(), &count
}

func answerFor(req dnsmessage.Message, v4 [4]byte, v6 [16]byte, cname bool) dnsmessage.Message {
	resp := dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeSuccess}}
	if len(req.Questions) == 0 {
		return resp
	}
	q := req.Questions[0]
	if cname {
		target, _ := dnsmessage.NewName("target.test.")
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.CNAMEResource{CNAME: target},
		})
	}
	switch q.Type {
	case dnsmessage.TypeA:
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AResource{A: v4},
		})
	case dnsmessage.TypeAAAA:
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AAAAResource{AAAA: v6},
		})
	}
	return resp
}

func TestLookupHostFallbackAfterSystemStall(t *testing.T) {
	setupDNSGlobals(t)
	dnsSystemGrace = 20 * time.Millisecond
	dnsSystemLookup = func(ctx context.Context, host string) ([]net.IP, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	addr, _ := startFakeDNS(t, func(req dnsmessage.Message) (dnsmessage.Message, bool) {
		return answerFor(req, [4]byte{203, 0, 113, 5}, [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, true), true
	})
	dnsFallbackServers = []string{addr}
	dnsDoHURL = ""

	ips, err := lookupHost(context.Background(), "example.test")
	if err != nil {
		t.Fatalf("lookupHost: %v", err)
	}
	if len(ips) < 2 || ips[0].String() != "203.0.113.5" || ips[len(ips)-1].String() != "2001:db8::7" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
	if notice := dnsNoticeText(); !strings.Contains(notice, "using 127.0.0.1") {
		t.Fatalf("missing fallback notice, got %q", notice)
	}
}

func TestLookupHostSystemFirst(t *testing.T) {
	setupDNSGlobals(t)
	dnsSystemLookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.7")}, nil
	}
	addr, count := startFakeDNS(t, func(req dnsmessage.Message) (dnsmessage.Message, bool) {
		return answerFor(req, [4]byte{203, 0, 113, 5}, [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, false), true
	})
	dnsFallbackServers = []string{addr}
	dnsDoHURL = ""

	ips, err := lookupHost(context.Background(), "local.test")
	if err != nil {
		t.Fatalf("lookupHost: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "10.0.0.7" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
	if got := atomic.LoadInt32(count); got != 0 {
		t.Fatalf("fallback was queried %d times, want 0", got)
	}
	if notice := dnsNoticeText(); notice != "" {
		t.Fatalf("unexpected notice %q", notice)
	}
}

func TestLookupHostSeedFallback(t *testing.T) {
	setupDNSGlobals(t)
	dnsSystemLookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return nil, errors.New("system resolver failed")
	}
	addr, _ := startFakeDNS(t, func(req dnsmessage.Message) (dnsmessage.Message, bool) {
		return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}, true
	})
	dnsFallbackServers = []string{addr}
	dnsDoHURL = ""
	dnsSeedIPs = map[string][]string{"seed.test": {"192.0.2.44"}}

	ips, err := lookupHost(context.Background(), "seed.test")
	if err != nil {
		t.Fatalf("lookupHost: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.44" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
	if notice := dnsNoticeText(); !strings.Contains(notice, "built-in IP for seed.test") {
		t.Fatalf("missing seed notice, got %q", notice)
	}
}

func TestLookupHostCache(t *testing.T) {
	setupDNSGlobals(t)
	var calls int32
	dnsSystemLookup = func(ctx context.Context, host string) ([]net.IP, error) {
		atomic.AddInt32(&calls, 1)
		return []net.IP{net.ParseIP("192.0.2.9")}, nil
	}
	dnsFallbackServers = nil
	dnsDoHURL = ""

	for i := 0; i < 2; i++ {
		ips, err := lookupHost(context.Background(), "cached.test")
		if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.9" {
			t.Fatalf("lookup %d: ips=%v err=%v", i, ips, err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("system lookups = %d, want 1", got)
	}
}

func TestDoHQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		var req dnsmessage.Message
		if err := req.Unpack(body); err != nil {
			http.Error(w, "unpack", http.StatusBadRequest)
			return
		}
		resp := answerFor(req, [4]byte{198, 51, 100, 12}, [16]byte{}, false)
		resp.Header.ID = req.Header.ID
		resp.Header.Response = true
		if len(resp.Questions) == 0 {
			resp.Questions = req.Questions
		}
		out, err := resp.Pack()
		if err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	setupDNSGlobals(t)
	dnsDoHURL = srv.URL
	ips, err := dnsDoHQuery(context.Background(), "doh.test", dnsmessage.TypeA)
	if err != nil {
		t.Fatalf("dnsDoHQuery: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "198.51.100.12" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
}

func TestDialContextFallback(t *testing.T) {
	setupDNSGlobals(t)
	dnsSystemLookup = func(ctx context.Context, host string) ([]net.IP, error) {
		if host != "dial.test" {
			return nil, errors.New("unexpected host")
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &net.Dialer{Timeout: time.Second}
	conn, err := dialContextFallback(context.Background(), d, "tcp", net.JoinHostPort("dial.test", port))
	if err != nil {
		t.Fatalf("dialContextFallback: %v", err)
	}
	_ = conn.Close()
}
