package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The OS resolver is tried first (it knows local names and search domains).
// If it fails or stalls, these public resolvers are queried in parallel.
var (
	dnsFallbackServers = []string{"9.9.9.9:53", "208.67.222.222:53", "1.1.1.1:53"}
	dnsDoHURL          = "https://1.1.1.1/dns-query"
	dnsSystemLookup    = func(ctx context.Context, host string) ([]net.IP, error) {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
		return ips, nil
	}
)

const (
	dnsLookupLimit  = 5 * time.Second
	dnsQueryTimeout = 2 * time.Second
	dnsCollectGrace = 100 * time.Millisecond
	dnsCacheTTL     = 5 * time.Minute
)

// A dedicated transport keeps DoH independent from http.DefaultTransport
// (which it helps install) and from environment proxies.
var dnsDoHClient = &http.Client{
	Timeout: dnsQueryTimeout,
	Transport: &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: dnsQueryTimeout}).DialContext,
		TLSHandshakeTimeout: dnsQueryTimeout,
	},
}

var dnsSystemGrace = 300 * time.Millisecond

// Last-resort IPv4 addresses for the built-in public hosts, used only when
// both the system resolver and every fallback resolver fail. TLS still
// verifies the original hostname, so a stale address simply fails to connect.
var dnsSeedIPs = map[string][]string{
	"relay.damus.io":          {"104.21.61.55", "172.67.206.128"},
	"nos.lol":                 {"142.132.206.70"},
	"relay.primal.net":        {"104.26.8.197", "172.67.68.169", "104.26.9.197"},
	"relay.nostr.band":        {"95.216.33.150"},
	"nostr.mom":               {"142.132.206.70"},
	"offchain.pub":            {"23.137.254.12"},
	"nostr-pub.wellorder.net": {"5.78.98.165"},
	"relay.snort.social":      {"185.18.221.135"},
	"relays.syncthing.net":    {"94.130.164.126", "94.130.221.203", "157.90.0.173"},
	"stun.cloudflare.com":     {"162.159.207.0"},
	"stun.l.google.com":       {"74.125.250.129"},
	"stun.nextcloud.com":      {"46.225.95.169"},
	"stun.relay.metered.ca":   {"172.233.54.160"},
	"api.ipify.org":           {"104.26.13.205", "172.67.74.152", "104.26.12.205"},
	"ipv4.icanhazip.com":      {"104.16.184.241", "104.16.185.241"},
}

type dnsCacheEntry struct {
	ips     []net.IP
	expires time.Time
}

var (
	dnsMu     sync.Mutex
	dnsCache  = map[string]dnsCacheEntry{}
	dnsNotice string
)

func dnsNoticeText() string {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	return dnsNotice
}

func setDNSNotice(format string, args ...interface{}) {
	dnsMu.Lock()
	if dnsNotice == "" {
		dnsNotice = fmt.Sprintf(format, args...)
	}
	dnsMu.Unlock()
}

func dnsCacheGet(host string) ([]net.IP, bool) {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	e, ok := dnsCache[host]
	if !ok || time.Now().After(e.expires) {
		return nil, false
	}
	ips := make([]net.IP, len(e.ips))
	copy(ips, e.ips)
	return ips, true
}

func dnsCachePut(host string, ips []net.IP) {
	copyIPs := make([]net.IP, len(ips))
	copy(copyIPs, ips)
	dnsMu.Lock()
	dnsCache[host] = dnsCacheEntry{ips: copyIPs, expires: time.Now().Add(dnsCacheTTL)}
	dnsMu.Unlock()
}

func dnsSeed(host string) ([]net.IP, bool) {
	raw, ok := dnsSeedIPs[strings.ToLower(host)]
	if !ok {
		return nil, false
	}
	var ips []net.IP
	for _, s := range raw {
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
		}
	}
	ips = normalizeIPs(ips)
	return ips, len(ips) > 0
}

func normalizeIPs(ips []net.IP) []net.IP {
	seen := map[string]bool{}
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		} else if ip16 := ip.To16(); ip16 != nil {
			ip = ip16
		} else {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if len(ip) == net.IPv4len {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}

type dnsLookupResult struct {
	ips []net.IP
	via string
	err error
}

// lookupHost resolves host through the OS first and falls back to public DNS
// and finally to built-in seed addresses for public litedrop hosts.
func lookupHost(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("empty host name")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	key := strings.ToLower(host)
	if ips, ok := dnsCacheGet(key); ok {
		return ips, nil
	}

	lctx, cancel := context.WithTimeout(ctx, dnsLookupLimit)
	defer cancel()

	sysLookup := dnsSystemLookup
	sysCh := make(chan dnsLookupResult, 1)
	go func() {
		ips, err := sysLookup(lctx, host)
		sysCh <- dnsLookupResult{ips: normalizeIPs(ips), err: err}
	}()

	var fbCh chan dnsLookupResult
	startFallback := func() {
		if fbCh != nil {
			return
		}
		fbCh = make(chan dnsLookupResult, 1)
		go func() {
			ips, via, err := fallbackLookup(lctx, host)
			fbCh <- dnsLookupResult{ips: ips, via: via, err: err}
		}()
	}

	grace := time.NewTimer(dnsSystemGrace)
	defer grace.Stop()
	graceC := grace.C
	sysDone, fbDone := false, false
	var sysErr, fbErr error

	for {
		select {
		case r := <-sysCh:
			sysCh = nil
			sysDone = true
			if r.err == nil && len(r.ips) > 0 {
				dnsCachePut(key, r.ips)
				return r.ips, nil
			}
			sysErr = r.err
			startFallback()
		case r := <-fbCh:
			fbCh = nil
			fbDone = true
			if r.err == nil && len(r.ips) > 0 {
				setDNSNotice("dns: system resolver failed; using %s", r.via)
				dnsCachePut(key, r.ips)
				return r.ips, nil
			}
			fbErr = r.err
		case <-graceC:
			graceC = nil
			startFallback()
		case <-lctx.Done():
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if ips, ok := dnsSeed(host); ok {
				setDNSNotice("dns: system resolver failed; using built-in IP for %s", host)
				dnsCachePut(key, ips)
				return ips, nil
			}
			if sysErr != nil {
				return nil, sysErr
			}
			if fbErr != nil {
				return nil, fbErr
			}
			return nil, fmt.Errorf("dns lookup for %s timed out", host)
		}

		if fbDone {
			if ips, ok := dnsSeed(host); ok {
				setDNSNotice("dns: system resolver failed; using built-in IP for %s", host)
				dnsCachePut(key, ips)
				return ips, nil
			}
		}
		if sysDone && fbDone {
			if sysErr != nil {
				return nil, sysErr
			}
			if fbErr != nil {
				return nil, fbErr
			}
			return nil, fmt.Errorf("no addresses for %s", host)
		}
	}
}

func fallbackLookup(ctx context.Context, host string) ([]net.IP, string, error) {
	type task struct {
		via   string
		query func(context.Context, string, dnsmessage.Type) ([]net.IP, error)
	}
	var tasks []task
	for _, server := range dnsFallbackServers {
		server := server
		name := server
		if h, _, err := net.SplitHostPort(server); err == nil {
			name = h
		}
		tasks = append(tasks, task{
			via: name,
			query: func(qctx context.Context, host string, qt dnsmessage.Type) ([]net.IP, error) {
				return dnsServerQuery(qctx, server, host, qt)
			},
		})
	}
	if dnsDoHURL != "" {
		tasks = append(tasks, task{
			via:   "DoH 1.1.1.1",
			query: dnsDoHQuery,
		})
	}
	if len(tasks) == 0 {
		return nil, "", errors.New("no fallback DNS resolvers")
	}

	qctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()
	type fallbackItem struct {
		ips []net.IP
		via string
	}
	ch := make(chan fallbackItem, len(tasks)*2)
	var wg sync.WaitGroup
	for _, t := range tasks {
		for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			wg.Add(1)
			go func(t task, qt dnsmessage.Type) {
				defer wg.Done()
				ips, err := t.query(qctx, host, qt)
				if err == nil && len(ips) > 0 {
					select {
					case ch <- fallbackItem{ips: ips, via: t.via}:
					case <-qctx.Done():
					}
				}
			}(t, qt)
		}
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	var all []net.IP
	var via string
	var graceC <-chan time.Time
	var grace *time.Timer
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for {
		select {
		case item, ok := <-ch:
			if !ok {
				if len(all) > 0 {
					return normalizeIPs(all), via, nil
				}
				return nil, "", fmt.Errorf("dns fallback failed for %s", host)
			}
			if via == "" {
				via = item.via
			}
			all = append(all, item.ips...)
			if graceC == nil {
				grace = time.NewTimer(dnsCollectGrace)
				graceC = grace.C
			}
		case <-graceC:
			return normalizeIPs(all), via, nil
		case <-qctx.Done():
			if len(all) > 0 {
				return normalizeIPs(all), via, nil
			}
			return nil, "", fmt.Errorf("dns fallback for %s: %w", host, qctx.Err())
		}
	}
}

func dnsBuildQuery(host string, qtype dnsmessage.Type) ([]byte, uint16, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	return packed, id, nil
}

type dnsReplyError struct {
	code dnsmessage.RCode
}

func (e dnsReplyError) Error() string {
	return "dns response: " + e.code.String()
}

func dnsParseResponse(raw []byte, id uint16) ([]net.IP, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, err
	}
	if msg.Header.ID != id {
		return nil, errors.New("dns response ID mismatch")
	}
	if !msg.Header.Response {
		return nil, errors.New("dns packet is not a response")
	}
	if msg.Header.RCode != dnsmessage.RCodeSuccess {
		return nil, dnsReplyError{code: msg.Header.RCode}
	}
	var ips []net.IP
	for _, ans := range msg.Answers {
		switch body := ans.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, net.IP(body.A[:]))
		case *dnsmessage.AAAAResource:
			ips = append(ips, net.IP(body.AAAA[:]))
		}
	}
	return normalizeIPs(ips), nil
}

func dnsServerQuery(ctx context.Context, server, host string, qtype dnsmessage.Type) ([]net.IP, error) {
	query, id, err := dnsBuildQuery(host, qtype)
	if err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()
	raw, err := dnsQueryUDP(qctx, server, query)
	if err == nil {
		truncated := len(raw) >= 4 && raw[2]&0x02 != 0
		if !truncated {
			ips, perr := dnsParseResponse(raw, id)
			if perr == nil {
				return ips, nil
			}
			var replyErr dnsReplyError
			if errors.As(perr, &replyErr) {
				return nil, perr
			}
		}
	}
	raw, err = dnsQueryTCP(qctx, server, query)
	if err != nil {
		return nil, err
	}
	return dnsParseResponse(raw, id)
}

func dnsWatchCancel(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() { close(done) }
}

func dnsSetDeadline(ctx context.Context, conn net.Conn) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
}

func dnsQueryUDP(ctx context.Context, server string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := dnsWatchCancel(ctx, conn)
	defer stop()
	dnsSetDeadline(ctx, conn)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func dnsQueryTCP(ctx context.Context, server string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := dnsWatchCancel(ctx, conn)
	defer stop()
	dnsSetDeadline(ctx, conn)
	if len(query) > 0xffff {
		return nil, errors.New("dns query too large")
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func dnsDoHQuery(ctx context.Context, host string, qtype dnsmessage.Type) ([]net.IP, error) {
	query, id, err := dnsBuildQuery(host, qtype)
	if err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, "POST", dnsDoHURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := dnsDoHClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return dnsParseResponse(body, id)
}

// installFallbackDNSTransport routes http.DefaultTransport dials through the
// fallback resolver; WebSocket and HTTP clients in dependencies use it.
func installFallbackDNS() {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return
	}
	clone := tr.Clone()
	clone.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		return dialContextFallback(ctx, d, network, addr)
	}
	http.DefaultTransport = clone
}

// dialContextFallback resolves addr itself instead of relying on the OS
// resolver, keeping the dialer's timeout and socket options.
func dialContextFallback(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
	if d == nil {
		d = &net.Dialer{}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	ips, err := lookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	ips = filterIPsForNetwork(ips, network)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return dialIPs(ctx, d, network, port, ips)
}

func dialTimeoutFallback(network, addr string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	return dialContextFallback(context.Background(), d, network, addr)
}

func filterIPsForNetwork(ips []net.IP, network string) []net.IP {
	if strings.HasSuffix(network, "4") || strings.HasSuffix(network, "6") {
		out := ips[:0]
		for _, ip := range ips {
			if strings.HasSuffix(network, "4") && ip.To4() != nil {
				out = append(out, ip)
			} else if strings.HasSuffix(network, "6") && ip.To4() == nil {
				out = append(out, ip)
			}
		}
		return out
	}
	return ips
}

type dialResult struct {
	conn net.Conn
	err  error
}

func dialIPs(ctx context.Context, d *net.Dialer, network, port string, ips []net.IP) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan dialResult, len(ips))
	for _, ip := range ips {
		go func(ip net.IP) {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			ch <- dialResult{conn: c, err: err}
		}(ip)
	}
	remaining := len(ips)
	var lastErr error
	for remaining > 0 {
		select {
		case <-ctx.Done():
			go drainDialResults(ch, remaining)
			return nil, ctx.Err()
		case r := <-ch:
			remaining--
			if r.err == nil {
				cancel()
				go drainDialResults(ch, remaining)
				return r.conn, nil
			}
			lastErr = r.err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("dial %s: no addresses", port)
}

func drainDialResults(ch <-chan dialResult, n int) {
	for i := 0; i < n; i++ {
		r := <-ch
		if r.conn != nil {
			r.conn.Close()
		}
	}
}
