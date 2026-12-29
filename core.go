package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gateway "github.com/jackpal/gateway"
	natpmp "github.com/jackpal/go-nat-pmp"
	qrcode "github.com/skip2/go-qrcode"
	synnat "github.com/syncthing/syncthing/lib/nat"
	synupnp "github.com/syncthing/syncthing/lib/upnp"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

// pendingSHAHex is the all-zero SHA-256 placeholder put in a token when the
// sender defers hashing; the receiver resolves the real hash in-band via the
// HASH command before final verification.
const pendingSHAHex = "0000000000000000000000000000000000000000000000000000000000000000"

// deferredHash carries a SHA-256 that may still be computing in the background.
type deferredHash struct {
	done   chan struct{}
	sum    string
	err    error
	hashed atomic.Int64 // bytes hashed so far, for progress display
	total  int64
}

// hashCountReaderAt counts bytes read by the background hash.
type hashCountReaderAt struct {
	r io.ReaderAt
	n *atomic.Int64
}

func (c hashCountReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n.Add(int64(n))
	return n, err
}

func newDeferredHash() *deferredHash { return &deferredHash{done: make(chan struct{})} }

func (d *deferredHash) resolve(sum string, err error) {
	d.sum, d.err = sum, err
	close(d.done)
}

// get blocks until the hash is available.
func (d *deferredHash) get() (string, error) {
	<-d.done
	return d.sum, d.err
}

// prepareFile: returns immediately with a pending (all-zero) SHA-256 in fm and
// hashes in the background via the returned deferredHash, so token generation
// doesn't wait minutes on large content. A directory is not archived: it is
// presented as a virtual concatenation of its files (see dir.go), described by
// a manifest the receiver fetches in-band — no temp tar.gz, no extra disk space.
func prepareFile(path string, all, debug bool) (srcPath string, src *dirSource, fm FileMeta, dh *deferredHash, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil, fm, nil, err
	}
	bgHash := func(r io.ReaderAt, size int64, cleanup func()) *deferredHash {
		d := newDeferredHash()
		d.total = size
		r = hashCountReaderAt{r, &d.hashed}
		go func() {
			t0 := time.Now()
			// One sequential reader, not hashWorkerCount(): this runs while
			// RANGE requests read elsewhere in the same data, and on an HDD
			// several parallel 8MB stripe reads starve the transfer with
			// seeks (a 160GB dir stalled at ~1%). Nothing waits on this hash
			// until the very end, so its speed doesn't matter.
			sum, err := hashFileConcurrent(r, size, 8<<20, 1)
			if cleanup != nil {
				cleanup()
			}
			d.resolve(sum, err)
			if debug {
				if err != nil {
					log.Printf("[send] background hash failed: %v", err)
				} else {
					log.Printf("[send] background hash done in %.1fs: %s", time.Since(t0).Seconds(), sum[:16])
				}
			}
		}()
		return d
	}
	if fi.IsDir() {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", nil, fm, nil, err
		}
		rootName := filepath.Base(abs)
		isVolRoot := filepath.Dir(abs) == abs
		if isVolRoot {
			// "D:\" → "D", "\\srv\share\" → "srv_share", "/" → "root".
			rootName = strings.Trim(strings.NewReplacer(":", "", `\`, "_").Replace(filepath.VolumeName(abs)), "_")
			if rootName == "" {
				rootName = "root"
			}
		}
		man, total, err := buildManifest(path, isVolRoot && !all)
		if err != nil {
			return "", nil, fm, nil, err
		}
		manGz, err := encodeManifest(man)
		if err != nil {
			return "", nil, fm, nil, err
		}
		fm = FileMeta{Name: rootName, Size: total, SHA256: pendingSHAHex, IsDir: true}
		src = newDirSource(path, man)
		src.manGz = manGz
		if debug {
			log.Printf("[send] manifest: %d entries, %s total", len(man), humanBytes(total))
		}
		hs := src.clone()
		return path, src, fm, bgHash(hs, total, func() { hs.Close() }), nil
	}
	// single file
	fm = FileMeta{Name: filepath.Base(path), Size: fi.Size(), SHA256: pendingSHAHex}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, fm, nil, err
	}
	return path, nil, fm, bgHash(f, fi.Size(), func() { f.Close() }), nil
}

// hashWorkerCount caps parallel-hash concurrency at 4, matching the direct-mode
// transfer worker count elsewhere in this file.
func hashWorkerCount() int {
	workers := runtime.NumCPU()
	if workers > 4 {
		workers = 4
	}
	return workers
}

// hashFileConcurrent computes the SHA-256 of r (size bytes) by reading stripe-sized
// ranges concurrently across workers goroutines via ReadAt, then feeding the bytes
// into a single hash.Hash in strict offset order. SHA-256 can't be computed out of
// order, but the disk read that feeds it can be parallelized.
func hashFileConcurrent(r io.ReaderAt, size int64, stripe int64, workers int) (string, error) {
	if stripe <= 0 {
		stripe = 8 << 20
	}
	n := int((size + stripe - 1) / stripe)
	if n < 1 {
		n = 1
	}
	if workers < 1 {
		workers = 1
	}
	if workers > n {
		workers = n
	}

	type piece struct {
		idx  int
		data []byte
	}
	tasks := make(chan int, n)
	for i := 0; i < n; i++ {
		tasks <- i
	}
	close(tasks)

	// Cap how far ahead of the in-order hashing position workers may read, so a
	// single stalled stripe can't let the others buffer the rest of the file in
	// memory. Worst case in flight ≈ (window + workers) stripes.
	window := 2 * workers
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	next := 0
	failed := false
	var readErr error
	fail := func(err error) {
		mu.Lock()
		if readErr == nil {
			readErr = err
		}
		failed = true
		cond.Broadcast()
		mu.Unlock()
	}

	results := make(chan piece, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range tasks {
				mu.Lock()
				for idx >= next+window && !failed {
					cond.Wait()
				}
				bail := failed
				mu.Unlock()
				if bail {
					return
				}
				off := int64(idx) * stripe
				ln := stripe
				if off+ln > size {
					ln = size - off
				}
				buf := make([]byte, ln)
				n, err := r.ReadAt(buf, off)
				if err != nil && err != io.EOF {
					fail(err)
					return
				}
				if int64(n) != ln {
					// File is shorter than expected (changed underneath us):
					// error out instead of hashing a zero-padded tail.
					fail(fmt.Errorf("short read at offset %d: got %d of %d bytes", off, n, ln))
					return
				}
				results <- piece{idx, buf}
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()

	pending := make(map[int][]byte)
	h := sha256.New()
	for p := range results {
		pending[p.idx] = p.data
		for {
			mu.Lock()
			cur := next
			mu.Unlock()
			d, ok := pending[cur]
			if !ok {
				break
			}
			h.Write(d)
			delete(pending, cur)
			mu.Lock()
			next++
			cond.Broadcast()
			mu.Unlock()
		}
	}
	if readErr != nil {
		return "", readErr
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// ensureFirewallRule adds an inbound Windows Firewall allow rule for this exe.
// Without it, listeners on random ports are silently blocked (the "Allow
// access" prompt nobody clicks on a server, or the Block rule it leaves when
// cancelled), so direct/reverse fail even with a public IP and fall to relay.
func ensureFirewallRule(debug bool) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	name := "name=litedrop " + exe
	if exec.Command("netsh", "advfirewall", "firewall", "show", "rule", name).Run() == nil {
		return ""
	}
	// Drop auto-created Block rules for this exe first: Block beats Allow.
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=all", "dir=in", "program="+exe).Run()
	out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", name,
		"dir=in", "action=allow", "program="+exe, "protocol=TCP", "profile=any", "enable=yes").CombinedOutput()
	if err != nil {
		if debug {
			log.Printf("[firewall] add rule failed: %v %s", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("warning: Windows Firewall may block incoming connections (direct mode will fall back to relay).\n"+
			"run litedrop once as administrator, or run as admin:\n"+
			"  netsh advfirewall firewall add rule name=\"litedrop %s\" dir=in action=allow program=\"%s\" protocol=TCP profile=any", exe, exe)
	}
	if debug {
		log.Printf("[firewall] added inbound allow rule for %s", exe)
	}
	return ""
}

// printStartupWarnings is printed after the startup blocks so warnings never
// interleave with a spinner.
func printStartupWarnings(firewallWarn string) {
	dnsNote := dnsNoticeText()
	if firewallWarn == "" && dnsNote == "" {
		return
	}
	fmt.Println()
	if firewallWarn != "" {
		fmt.Println(yellow("  " + strings.ReplaceAll(firewallWarn, "\n", "\n  ")))
	}
	if dnsNote != "" {
		fmt.Println(yellow("  " + dnsNote))
	}
}

// chooseAdvertisedAddr replaces unspecified listen addresses with a concrete local IP.
func chooseAdvertisedAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if host == "0.0.0.0" || host == "::" || host == "[::]" || host == "" {
		conn, err := net.Dial("udp", "8.8.8.8:80")
		if err != nil {
			return "127.0.0.1:" + port
		}
		defer conn.Close()
		localAddr := conn.LocalAddr().String()
		lip, _, _ := net.SplitHostPort(localAddr)
		return net.JoinHostPort(lip, port)
	}
	return listenAddr
}

// portMapping is an outward-facing address obtained by punching a hole for a
// local port. Via is the mechanism label ("nat-pmp"/"upnp"), Note the
// human-readable connectivity hint.
type portMapping struct {
	Addr string
	Via  string
	Note string
}

// discoverPortMappings asks the gateway for PCP/NAT-PMP and UPnP mappings of local
// port and returns the resulting outward addresses plus a release func that
// removes them. Used for both the transfer port and the web port, so the two
// never share a mapping.
func discoverPortMappings(port int, debug bool, noNAT bool) ([]portMapping, func()) {
	if noNAT {
		return nil, nil
	}
	var maps []portMapping
	var releases []func()
	addRelease := func(fn func()) {
		if fn == nil {
			return
		}
		releases = append(releases, fn)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var gatewayMap portMapping
	var gatewayRelease func()
	wg.Add(1)
	go func() {
		defer wg.Done()
		if gw, err := gateway.DiscoverGateway(); err == nil {
			// PCP and NAT-PMP share a port and may refer to the same mapping.
			if m, release, err := pcpMap(ctx, &net.UDPAddr{IP: gw, Port: 5351}, port, debug); err == nil {
				gatewayMap, gatewayRelease = m, release
				return
			} else if debug {
				log.Printf("[pcp] %v; trying NAT-PMP", err)
			}
			client := natpmp.NewClientWithTimeout(gw, 3*time.Second)
			if client != nil {
				if res, err := client.AddPortMapping("tcp", port, port, natpmp.RECOMMENDED_MAPPING_LIFETIME_SECONDS); err == nil {
					if ext, err := client.GetExternalAddress(); err == nil {
						externalIP := net.IP(ext.ExternalIPAddress[:]).String()
						mapped := net.JoinHostPort(externalIP, strconv.Itoa(int(res.MappedExternalPort)))
						gatewayMap = portMapping{
							Addr: mapped,
							Via:  "nat-pmp",
							Note: fmt.Sprintf("nat-pmp -> %s (lifetime %ds)", mapped, res.PortMappingLifetimeInSeconds),
						}
						gatewayRelease = func() {
							_, _ = client.AddPortMapping("tcp", port, int(res.MappedExternalPort), 0)
						}
						go natpmpRefreshLoop(ctx, client, port, natpmp.RECOMMENDED_MAPPING_LIFETIME_SECONDS)
					}
				}
			}
		}

	}()
	upnpCtx, upnpCancel := context.WithTimeout(context.Background(), 10*time.Second)
	devices := synupnp.Discover(upnpCtx, 0, 4*time.Second)
	upnpCancel()
	for _, dev := range devices {
		if !supportsIPv4(dev) {
			continue
		}
		mapCtx, mapCancel := context.WithTimeout(context.Background(), 5*time.Second)
		extPort, err := dev.AddPortMapping(mapCtx, synnat.TCP, port, port, "litedrop", 3600*time.Second)
		mapCancel()
		if err != nil {
			continue
		}
		ipCtx, ipCancel := context.WithTimeout(context.Background(), 3*time.Second)
		externalIP, err := externalIPv4(dev, ipCtx)
		ipCancel()
		if err != nil || externalIP == nil || externalIP.IsUnspecified() {
			continue
		}
		mapped := net.JoinHostPort(externalIP.String(), strconv.Itoa(extPort))
		maps = append(maps, portMapping{
			Addr: mapped,
			Via:  "upnp",
			Note: fmt.Sprintf("upnp -> %s via %s", mapped, dev.ID()),
		})
		go upnpRefreshLoop(ctx, dev, port, 3600*time.Second)
		addRelease(func(d synnat.Device, externalPort int) func() {
			return func() {
				releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer releaseCancel()
				if deleter, ok := d.(interface {
					DeletePortMapping(context.Context, synnat.Protocol, int) error
				}); ok {
					_ = deleter.DeletePortMapping(releaseCtx, synnat.TCP, externalPort)
				} else {
					_, _ = d.AddPortMapping(releaseCtx, synnat.TCP, port, externalPort, "litedrop-clear", 0)
				}
			}
		}(dev, extPort))
	}

	wg.Wait()
	if gatewayMap.Addr != "" {
		maps = append(maps, gatewayMap)
		addRelease(gatewayRelease)
	}
	if debug {
		for _, m := range maps {
			log.Printf("[nat] %s", m.Note)
		}
	}
	maps = keepRoutableMappings(maps, debug)
	// Diagnostic only. A gateway with several WAN addresses answers each UPnP
	// service with its own address, and outbound traffic can leave through a
	// different one than the mapping was created on, so the outward address is
	// not authoritative here — the peer must dial the address the mapping
	// actually lives on. Hence: report the mismatch, change nothing.
	if debug && len(maps) > 0 {
		if ext := publicEgressIP(); ext != "" {
			for _, m := range maps {
				if host, _, err := net.SplitHostPort(m.Addr); err == nil && host != ext {
					log.Printf("[nat] %s: this host's outward address is %s; the link only works if the peer dials the mapped address", m.Addr, ext)
				}
			}
		}
	}

	var release func()
	if len(releases) > 0 {
		release = func() {
			cancel()
			for i := len(releases) - 1; i >= 0; i-- {
				func(fn func()) {
					defer func() { _ = recover() }()
					fn()
				}(releases[i])
			}
		}
	} else {
		cancel()
	}
	return maps, release
}

// keepRoutableMappings drops mappings whose gateway-reported "external" address
// is not routable from outside. Routers that expose one UPnP WAN service per
// interface answer GetExternalIPv4Address for the LAN-side instance with that
// interface's own address, which yields a link the remote peer can never reach
// (and that would otherwise be the first link and the QR). The mapping itself is
// kept on the router; only the advertisement is skipped. CGNAT space (100.64/10)
// is kept on purpose: it is the router's real WAN address.
func keepRoutableMappings(maps []portMapping, debug bool) []portMapping {
	out := make([]portMapping, 0, len(maps))
	for _, m := range maps {
		host, _, err := net.SplitHostPort(m.Addr)
		ip := net.ParseIP(host)
		if err == nil && ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
			out = append(out, m)
			continue
		}
		if debug {
			log.Printf("[nat] %s: gateway reported a non-routable external address, not advertised", m.Addr)
		}
	}
	return out
}

// publicEgressIP returns the IPv4 address an outside server sees for this host.
func publicEgressIP() string {
	cli := &http.Client{Timeout: 3 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"} {
		resp, err := cli.Get(u)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if ip4 := net.ParseIP(strings.TrimSpace(string(body))).To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ""
}

// localIPv4Addrs returns the host's non-loopback IPv4 addresses, for LAN
// links, with the default-route address first (the one another machine on the
// same real network is most likely to reach).
func localIPv4Addrs() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, ia := range addrs {
			var ip net.IP
			switch v := ia.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() {
				continue
			}
			out = append(out, ip4.String())
		}
	}
	// Dialing UDP only consults the routing table; no packet is sent.
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if primary := ua.IP.To4(); primary != nil {
				for i, ip := range out {
					if ip == primary.String() {
						if i > 0 {
							out[0], out[i] = out[i], out[0]
						}
						break
					}
				}
			}
		}
		c.Close()
	}
	return out
}

func gatherAltAddrs(primaryAddr string, ln net.Listener, debug bool, noNAT bool) ([]string, []string, func()) {
	addr := ln.Addr().String()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		if debug {
			log.Printf("[send] failed to parse listen addr %s: %v", addr, err)
		}
		return []string{primaryAddr}, []string{}, nil
	}
	port, _ := strconv.Atoi(portStr)

	seen := make(map[string]struct{})
	var alts []string
	var notes []string
	addCandidate := func(addr, note string) {
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		alts = append(alts, addr)
		if note != "" {
			notes = append(notes, note)
		}
	}

	addCandidate(primaryAddr, fmt.Sprintf("listener -> %s", primaryAddr))

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, ia := range addrs {
				var ip net.IP
				switch v := ia.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if !ip.IsGlobalUnicast() || (ip.To4() == nil && ip.IsPrivate()) {
					continue
				}
				addr := net.JoinHostPort(ip.String(), portStr)
				note := fmt.Sprintf("lan %s -> %s", iface.Name, addr)
				addCandidate(addr, note)
			}
		}
	}

	maps, release := discoverPortMappings(port, debug, noNAT)
	for _, m := range maps {
		addCandidate(m.Addr, m.Note)
	}

	return alts, notes, release
}

// natpmpRefreshLoop re-adds a NAT-PMP mapping at half its lifetime so it does
// not expire during long transfers. It returns when ctx is cancelled or the
// router stops accepting the mapping.
func natpmpRefreshLoop(ctx context.Context, client *natpmp.Client, port int, lifetime int) {
	interval := time.Duration(lifetime/2) * time.Second
	if interval < time.Minute {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := client.AddPortMapping("tcp", port, port, lifetime); err != nil {
				return
			}
		}
	}
}

// upnpRefreshLoop re-adds a UPnP port mapping at half its lifetime.
func upnpRefreshLoop(ctx context.Context, dev synnat.Device, port int, lifetime time.Duration) {
	interval := lifetime / 2
	if interval < time.Minute {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			mctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := dev.AddPortMapping(mctx, synnat.TCP, port, port, "litedrop", lifetime)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func pruneAltAddrs(primary string, alts []string) []string {
	seen := make(map[string]struct{})
	if primary != "" {
		seen[primary] = struct{}{}
	}
	var out []string
	for _, addr := range alts {
		if addr == "" {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

func findGatewayInterface(gw net.IP) (string, net.IP) {
	if gw == nil || gw.IsUnspecified() {
		return "", nil
	}
	gw4 := gw.To4()
	if gw4 != nil {
		gw = gw4
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip == nil {
				continue
			}
			if gw.To4() != nil && ip.To4() == nil {
				continue
			}
			if ipNet.Contains(gw) {
				return iface.Name, ip
			}
		}
	}
	return "", nil
}

func relayCandidateList(flagVal string) []string {
	mode := strings.TrimSpace(flagVal)
	modeLower := strings.ToLower(mode)
	switch modeLower {
	case "none", "off", "disable", "disabled":
		return nil
	}
	if modeLower != "" && modeLower != "auto" {
		return uniqueStrings(parseRelayList(mode))
	}
	candidates := parseRelayList(os.Getenv(relayEnvVar))
	if len(candidates) == 0 {
		candidates = append(candidates, defaultRelays...)
	}
	return uniqueStrings(candidates)
}

func parseRelayList(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		part = strings.TrimPrefix(part, "relay://")
		out = append(out, part)
	}
	return out
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func createToken(sess Session) (string, []byte, error) {
	sessionKey := make([]byte, sessionKeyLen)
	if _, err := rand.Read(sessionKey); err != nil {
		return "", nil, err
	}
	payload, err := encodeSessionBinary(sess)
	if err != nil {
		return "", nil, err
	}
	encKey, err := deriveKey(sessionKey, []byte("mitsync-token-v2"))
	if err != nil {
		return "", nil, err
	}
	var nonce [tokenNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, err
	}
	sealed := secretbox.Seal(nil, payload, &nonce, encKey)
	buf := make([]byte, 0, 1+sessionKeyLen+tokenNonceLen+len(sealed))
	buf = append(buf, tokenVersion)
	buf = append(buf, sessionKey...)
	buf = append(buf, nonce[:]...)
	buf = append(buf, sealed...)
	return base64.RawURLEncoding.EncodeToString(buf), sessionKey, nil
}

func parseToken(token string) (Session, []byte, error) {
	var sess Session
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		return sess, nil, err
	}
	minLen := 1 + sessionKeyLen + tokenNonceLen + secretbox.Overhead
	if len(raw) < minLen {
		return sess, nil, errors.New("token too short")
	}
	if raw[0] != tokenVersion {
		return sess, nil, fmt.Errorf("unsupported token version: %d", raw[0])
	}
	sessionKey := raw[1 : 1+sessionKeyLen]
	var nonce [tokenNonceLen]byte
	copy(nonce[:], raw[1+sessionKeyLen:1+sessionKeyLen+tokenNonceLen])
	ciphertext := raw[1+sessionKeyLen+tokenNonceLen:]
	encKey, err := deriveKey(sessionKey, []byte("mitsync-token-v2"))
	if err != nil {
		return sess, nil, err
	}
	plain, ok := secretbox.Open(nil, ciphertext, &nonce, encKey)
	if !ok {
		return sess, nil, errors.New("token decryption failed")
	}
	sess, err = decodeSessionBinary(plain)
	if err != nil {
		return sess, nil, err
	}
	return sess, append([]byte(nil), sessionKey...), nil
}

func parseShortToken(token string) (shortID string, shortKey []byte, err error) {
	compact := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(token), "-", ""))
	if len(compact) != shortTokenGroupSize*shortTokenGroups {
		return "", nil, fmt.Errorf("invalid short token length")
	}
	for _, ch := range compact {
		if !shortTokenCharAllowed(ch) {
			return "", nil, fmt.Errorf("short token contains unsupported characters")
		}
	}
	idPart := compact[:shortTokenIDChars]
	keyPart := compact[shortTokenIDChars:]
	return idPart, shortTokenKey(idPart, keyPart), nil
}

// shortTokenKey stretches the ~47-bit short-token key with scrypt. The Nostr
// event holding the long token is public (findable by its ID tag), so a fast
// KDF would let anyone brute-force it offline within its 1h lifetime.
func shortTokenKey(id, keyPart string) []byte {
	k, err := scrypt.Key([]byte("shortkey:"+keyPart), []byte("litedrop-short-v2:"+id), 1<<15, 8, 1, 32)
	if err != nil {
		panic(err) // only on invalid constant parameters
	}
	return k
}

func looksLikeShortToken(token string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(token), "-", ""))
	if len(compact) != shortTokenGroupSize*shortTokenGroups {
		return false
	}
	for _, ch := range compact {
		if !shortTokenCharAllowed(ch) {
			return false
		}
	}
	return true
}

func parseAnyToken(token string, debug bool) (Session, []byte, string, error) {
	token = strings.TrimSpace(token)
	if looksLikeShortToken(token) {
		shortID, shortKey, err := parseShortToken(token)
		if err != nil {
			return Session{}, nil, "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		longToken, err := nostrResolveShortToken(ctx, shortID, shortKey, debug)
		cancel()
		if err != nil {
			return Session{}, nil, "", fmt.Errorf("short token lookup failed: %w", err)
		}
		sess, sessionKey, err := parseToken(longToken)
		if err != nil {
			return Session{}, nil, "", fmt.Errorf("resolved token is invalid: %w", err)
		}
		return sess, sessionKey, longToken, nil
	}
	sess, sessionKey, err := parseToken(token)
	if err != nil {
		return Session{}, nil, "", err
	}
	return sess, sessionKey, token, nil
}

func randomShortTokenChars(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("invalid short token length")
	}
	b := make([]byte, n)
	rb := make([]byte, n)
	if _, err := rand.Read(rb); err != nil {
		return "", err
	}
	for i := 0; i < n; i++ {
		if int(rb[i]%100) < shortTokenDigitPct {
			b[i] = shortTokenDigits[int(rb[i])%len(shortTokenDigits)]
		} else {
			b[i] = shortTokenLetters[int(rb[i])%len(shortTokenLetters)]
		}
	}
	return string(b), nil
}

func shortTokenCharAllowed(ch rune) bool {
	return strings.ContainsRune(shortTokenDigits, ch) || strings.ContainsRune(shortTokenLetters, ch)
}

func groupToken(s string, group int) string {
	if group <= 0 || len(s) == 0 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s) + len(s)/group)
	for i, ch := range s {
		if i > 0 && i%group == 0 {
			out.WriteByte('-')
		}
		out.WriteRune(ch)
	}
	return out.String()
}

func encodeSessionBinary(sess Session) ([]byte, error) {
	var buf bytes.Buffer
	sha, err := hex.DecodeString(sess.File.SHA256)
	if err != nil || len(sha) != 32 {
		return nil, fmt.Errorf("invalid sha256 hex: %s", sess.File.SHA256)
	}
	buf.Write(sha)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(sess.File.Size))
	buf.Write(tmp[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(sess.Ts))
	buf.Write(ts[:])
	allAddrs := append([]string{sess.Addr}, sess.AltAddrs...)
	if len(allAddrs) > 255 {
		allAddrs = allAddrs[:255]
	}
	buf.WriteByte(byte(len(allAddrs)))
	for _, addr := range allAddrs {
		if len(addr) > 255 {
			addr = addr[:255]
		}
		buf.WriteByte(byte(len(addr)))
		buf.WriteString(addr)
	}
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(len(sess.Relay)))
	buf.Write(rl[:])
	buf.WriteString(sess.Relay)
	name := sess.File.Name
	if len(name) > 255 {
		name = name[:255]
	}
	buf.WriteByte(byte(len(name)))
	buf.WriteString(name)
	if sess.NostrPubKey != "" {
		npk, err := hex.DecodeString(sess.NostrPubKey)
		if err == nil && len(npk) == 32 {
			buf.WriteByte(32)
			buf.Write(npk)
		}
	}
	if sess.File.IsDir {
		buf.WriteByte(0xBB)
	}
	if sess.STDeviceID != "" {
		stID, err := hex.DecodeString(sess.STDeviceID)
		if err == nil && len(stID) == 32 {
			buf.WriteByte(0xAA)
			buf.Write(stID)
			count := len(sess.STRelays)
			if count > 255 {
				count = 255
			}
			buf.WriteByte(byte(count))
			for _, r := range sess.STRelays[:count] {
				if len(r) > 255 {
					r = r[:255]
				}
				buf.WriteByte(byte(len(r)))
				buf.WriteString(r)
			}
		}
	}
	return buf.Bytes(), nil
}

func decodeSessionBinary(data []byte) (Session, error) {
	var sess Session
	if len(data) < 32+8+8+1 {
		return sess, errors.New("binary payload too short")
	}
	r := bytes.NewReader(data)
	sha := make([]byte, 32)
	if _, err := io.ReadFull(r, sha); err != nil {
		return sess, err
	}
	sess.File.SHA256 = hex.EncodeToString(sha)
	var sizeBuf [8]byte
	if _, err := io.ReadFull(r, sizeBuf[:]); err != nil {
		return sess, err
	}
	sess.File.Size = int64(binary.BigEndian.Uint64(sizeBuf[:]))
	var tsBuf [8]byte
	if _, err := io.ReadFull(r, tsBuf[:]); err != nil {
		return sess, err
	}
	sess.Ts = int64(binary.BigEndian.Uint64(tsBuf[:]))
	countByte, err := r.ReadByte()
	if err != nil {
		return sess, err
	}
	count := int(countByte)
	for i := 0; i < count; i++ {
		lenByte, err := r.ReadByte()
		if err != nil {
			return sess, err
		}
		addrBuf := make([]byte, int(lenByte))
		if _, err := io.ReadFull(r, addrBuf); err != nil {
			return sess, err
		}
		if i == 0 {
			sess.Addr = string(addrBuf)
		} else {
			sess.AltAddrs = append(sess.AltAddrs, string(addrBuf))
		}
	}
	var rlBuf [2]byte
	if _, err := io.ReadFull(r, rlBuf[:]); err != nil {
		return sess, err
	}
	relayLen := int(binary.BigEndian.Uint16(rlBuf[:]))
	if relayLen > 0 {
		relayBuf := make([]byte, relayLen)
		if _, err := io.ReadFull(r, relayBuf); err != nil {
			return sess, err
		}
		sess.Relay = string(relayBuf)
	}
	nameLenByte, err := r.ReadByte()
	if err != nil {
		return sess, err
	}
	nameBuf := make([]byte, int(nameLenByte))
	if _, err := io.ReadFull(r, nameBuf); err != nil {
		return sess, err
	}
	sess.File.Name = string(nameBuf)
	if r.Len() > 0 {
		npkLen, err := r.ReadByte()
		if err == nil && npkLen == 32 {
			npk := make([]byte, 32)
			if _, err := io.ReadFull(r, npk); err == nil {
				sess.NostrPubKey = hex.EncodeToString(npk)
			}
		}
	}
	for r.Len() > 0 {
		marker, err := r.ReadByte()
		if err != nil {
			break
		}
		if marker == 0xBB {
			sess.File.IsDir = true
			continue
		}
		if marker == 0xAA {
			stID := make([]byte, 32)
			if _, err := io.ReadFull(r, stID); err == nil {
				sess.STDeviceID = hex.EncodeToString(stID)
				if r.Len() > 0 {
					relayCount, _ := r.ReadByte()
					for i := 0; i < int(relayCount) && r.Len() > 0; i++ {
						rLen, _ := r.ReadByte()
						rBuf := make([]byte, int(rLen))
						if _, err := io.ReadFull(r, rBuf); err == nil {
							sess.STRelays = append(sess.STRelays, string(rBuf))
						}
					}
				}
			}
		}
	}
	return sess, nil
}

func deriveKey(secret, info []byte) (*[32]byte, error) {
	var key [32]byte
	reader := hkdf.New(sha256.New, secret, nil, info)
	if _, err := io.ReadFull(reader, key[:]); err != nil {
		return nil, err
	}
	return &key, nil
}

type secureConn struct {
	conn      net.Conn
	rawReader io.Reader
	writeKey  [32]byte
	readKey   [32]byte
	writeMu   sync.Mutex
	readMu    sync.Mutex
	writeSeq  uint64
	readSeq   uint64
	readBuf   []byte
	writeBuf  []byte
	sealedBuf []byte
}

const maxFramePayload = 512 << 10

func newSecureConn(conn net.Conn, rawReader io.Reader, sessionKey []byte, isServer bool) (*secureConn, error) {
	// Per-connection random salt mixed into key derivation. Without it every
	// connection of a session (parallel workers, reconnects) would encrypt with
	// the same keys and the same counter nonces starting at 0 — catastrophic
	// keystream reuse for XSalsa20-Poly1305, observable by e.g. a relay operator.
	// The client (the side that sent the token) generates and sends the salt.
	var salt [16]byte
	if isServer {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(rawReader, salt[:]); err != nil {
			return nil, fmt.Errorf("read conn salt: %w", err)
		}
		_ = conn.SetReadDeadline(time.Time{})
	} else {
		if _, err := rand.Read(salt[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(salt[:]); err != nil {
			return nil, fmt.Errorf("send conn salt: %w", err)
		}
	}
	s2cKey, err := deriveKey(sessionKey, append([]byte("mitsync-s2c-v2:"), salt[:]...))
	if err != nil {
		return nil, err
	}
	c2sKey, err := deriveKey(sessionKey, append([]byte("mitsync-c2s-v2:"), salt[:]...))
	if err != nil {
		return nil, err
	}
	sc := &secureConn{conn: conn, rawReader: rawReader}
	if isServer {
		sc.writeKey = *s2cKey
		sc.readKey = *c2sKey
	} else {
		sc.writeKey = *c2sKey
		sc.readKey = *s2cKey
	}
	return sc, nil
}

func (sc *secureConn) makeNonce(seq uint64) [24]byte {
	var nonce [24]byte
	binary.LittleEndian.PutUint64(nonce[:8], seq)
	return nonce
}

func (sc *secureConn) Write(p []byte) (int, error) {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	totalWritten := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxFramePayload {
			chunk = p[:maxFramePayload]
		}
		p = p[len(chunk):]
		nonce := sc.makeNonce(sc.writeSeq)
		sc.writeSeq++
		sealed := secretbox.Seal(nil, chunk, &nonce, &sc.writeKey)
		totalLen := 4 + len(sealed)
		if cap(sc.writeBuf) < totalLen {
			sc.writeBuf = make([]byte, totalLen)
		}
		buf := sc.writeBuf[:totalLen]
		binary.BigEndian.PutUint32(buf[:4], uint32(len(sealed)))
		copy(buf[4:], sealed)
		if _, err := sc.conn.Write(buf); err != nil {
			return totalWritten, err
		}
		totalWritten += len(chunk)
	}
	return totalWritten, nil
}

func (sc *secureConn) Read(p []byte) (int, error) {
	sc.readMu.Lock()
	defer sc.readMu.Unlock()
	if len(sc.readBuf) > 0 {
		n := copy(p, sc.readBuf)
		sc.readBuf = sc.readBuf[n:]
		return n, nil
	}
	// Give the peer enough time to send the first encrypted frame.
	// Reverse mode may keep authenticated sockets open for a while
	// before the receiver starts issuing RANGE commands.
	sc.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(sc.rawReader, hdr[:]); err != nil {
		return 0, err
	}
	frameLen := binary.BigEndian.Uint32(hdr[:])
	if frameLen > uint32(maxFramePayload+secretbox.Overhead) {
		return 0, errors.New("encrypted frame too large")
	}
	payloadTimeout := 10*time.Second + time.Duration(frameLen/(30*1024))*time.Second
	sc.conn.SetReadDeadline(time.Now().Add(payloadTimeout))
	if int(frameLen) > cap(sc.sealedBuf) {
		sc.sealedBuf = make([]byte, frameLen)
	}
	sealed := sc.sealedBuf[:frameLen]
	if _, err := io.ReadFull(sc.rawReader, sealed); err != nil {
		return 0, err
	}
	nonce := sc.makeNonce(sc.readSeq)
	sc.readSeq++
	plain, ok := secretbox.Open(nil, sealed, &nonce, &sc.readKey)
	if !ok {
		return 0, errors.New("frame decryption failed")
	}
	n := copy(p, plain)
	if n < len(plain) {
		sc.readBuf = plain[n:]
	}
	return n, nil
}

func (sc *secureConn) Close() error                       { return sc.conn.Close() }
func (sc *secureConn) LocalAddr() net.Addr                { return sc.conn.LocalAddr() }
func (sc *secureConn) RemoteAddr() net.Addr               { return sc.conn.RemoteAddr() }
func (sc *secureConn) SetDeadline(t time.Time) error      { return sc.conn.SetDeadline(t) }
func (sc *secureConn) SetReadDeadline(t time.Time) error  { return sc.conn.SetReadDeadline(t) }
func (sc *secureConn) SetWriteDeadline(t time.Time) error { return sc.conn.SetWriteDeadline(t) }

// authLine is what goes on the wire instead of the token. The token embeds the
// session key, so sending it in clear would hand the key to any relay operator
// or to whoever answers a candidate address; a hash proves knowledge without
// revealing it.
func authLine(token string) string {
	h := sha256.Sum256([]byte("litedrop-auth-v1:" + strings.TrimSpace(token)))
	return "AUTH " + hex.EncodeToString(h[:])
}

func sendTokenLine(conn net.Conn, token string) error {
	line := authLine(token) + "\n"
	if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte(line)); err != nil {
		return err
	}
	return conn.SetWriteDeadline(time.Time{})
}

type chunkState struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
	Done   bool  `json:"done"`
}

type resumeMeta struct {
	File        FileMeta     `json:"file"`
	ManifestSHA string       `json:"manifest_sha,omitempty"` // directory transfers only
	Chunks      []chunkState `json:"chunks"`
}

const (
	transferModeDirect  = "direct"
	transferModeReverse = "reverse"
	transferModeRelay   = "relay"
	punchMode           = "TCP punch"
	kcpMode             = "ICE/KCP"
)

type transferRoute struct {
	name string
	dial func() (net.Conn, *bufio.Reader, error)
}

// A verified KCP path stays available if the simultaneous TCP open drops.
type directRoutes struct {
	mu       sync.Mutex
	tcp, udp *transferRoute
}

func (r *directRoutes) current() *transferRoute {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tcp != nil {
		return r.tcp
	}
	return r.udp
}

func (r *directRoutes) offer(route *transferRoute) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tcp != nil && r.tcp.name != punchMode {
		return false
	}
	if route.name == kcpMode {
		r.udp = route
		return r.tcp == nil
	}
	if r.tcp != nil || (r.udp != nil && route.name != punchMode) {
		return false
	}
	r.tcp = route
	return true
}

func (r *directRoutes) drop(route *transferRoute) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.udp == route {
		r.udp = nil
	}
	if r.tcp == route {
		r.tcp = nil
	}
}

func receiveChunksWithResume(sess Session, savePath string, debug bool, base *transferRoute, upgrade *directRoutes) error {
	mode := base.name
	if selected := upgrade.current(); selected != nil {
		mode = selected.name
	}
	if debug {
		log.Printf("[recv] resume transfer start (%s mode)", mode)
	}

	tmpPath := savePath + ".part"
	metaPath := savePath + ".part.json"
	chunkSize := int64(8 << 20)
	if sess.File.Size <= 64<<20 {
		chunkSize = 2 << 20
	} else if sess.File.Size <= 256<<20 {
		chunkSize = 4 << 20
	}
	currentRoute := func() *transferRoute {
		if direct := upgrade.current(); direct != nil {
			return direct
		}
		return base
	}
	failed := func(route *transferRoute) {
		if upgrade != nil && route != base {
			upgrade.drop(route)
		}
	}
	getModeConn := func() (net.Conn, *bufio.Reader, error) {
		route := currentRoute()
		c, r, err := route.dial()
		if err != nil && route != base {
			failed(route)
			return currentRoute().dial()
		}
		return c, r, err
	}

	// Directory transfer: fetch the manifest first — the chunk layout identity
	// and the destination tree both derive from it. No archive is involved:
	// ranges map into a virtual concatenation of the directory's files.
	var man []manifestEntry
	var pre []int64 // dir only: per-entry size on disk before this run
	manSHA := ""
	if sess.File.IsDir {
		stopSpin := startSpinner("fetching file list", nil)
		fetched, err := fetchManifest(getModeConn)
		stopSpin()
		if err != nil {
			return fmt.Errorf("fetch manifest: %w", err)
		}
		man = fetched
		var total int64
		for _, e := range man {
			if !e.Dir {
				total += e.Size
			}
		}
		if total != sess.File.Size {
			return fmt.Errorf("manifest total %d does not match token size %d", total, sess.File.Size)
		}
		manSHA = manifestSHA(man)
		stopSpin = startSpinner("creating files", func() string {
			return fmt.Sprintf("%d / %d", layoutDone.Load(), len(man))
		})
		pre, err = createDirLayout(savePath, man)
		stopSpin()
		if err != nil {
			return err
		}
		if debug {
			log.Printf("[recv] manifest: %d entries, %s", len(man), humanBytes(total))
		}
	}

	var meta resumeMeta
	if data, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(data, &meta)
	}
	freshMeta := false
	// With a deferred-hash token the SHA is the all-zero placeholder, so the
	// effective resume identity is name+size (plus the manifest for
	// directories); a stale same-size partial is caught by the final hash
	// check and re-downloaded.
	if meta.File.Size != sess.File.Size || meta.File.Name != sess.File.Name || meta.File.SHA256 != sess.File.SHA256 || meta.ManifestSHA != manSHA {
		freshMeta = true
		meta = resumeMeta{File: sess.File, ManifestSHA: manSHA}
		for off := int64(0); off < sess.File.Size; off += chunkSize {
			ln := chunkSize
			if off+ln > sess.File.Size {
				ln = sess.File.Size - off
			}
			meta.Chunks = append(meta.Chunks, chunkState{Offset: off, Length: ln})
		}
	}

	// Adopt a file previously downloaded by other means (e.g. WebDAV/HTTP) so we
	// only fetch the missing tail: when we have no resume metadata of our own,
	// there is no in-progress .part, and a single-file target of acceptable size
	// already exists, reuse its bytes as the completed prefix. The chunk that
	// straddles the existing tail is re-downloaded, and the final SHA-256 check
	// catches any corruption in the reused bytes.
	adopted := false
	if freshMeta && !sess.File.IsDir {
		if _, statErr := os.Stat(tmpPath); errors.Is(statErr, os.ErrNotExist) {
			if fi, statErr := os.Stat(savePath); statErr == nil && fi.Mode().IsRegular() {
				existing := fi.Size()
				if existing > 0 && existing <= sess.File.Size {
					reusable := 0
					for i := range meta.Chunks {
						c := meta.Chunks[i]
						if c.Offset+c.Length <= existing {
							reusable++
						}
					}
					// Only adopt (and rename the user's file) when it actually
					// saves work; otherwise leave it untouched and download normally.
					if reusable > 0 {
						if err := os.Rename(savePath, tmpPath); err == nil {
							for i := range meta.Chunks {
								c := meta.Chunks[i]
								if c.Offset+c.Length <= existing {
									meta.Chunks[i].Done = true
								}
							}
							adopted = true
							fmt.Printf("found existing %s (%s) — reusing %d/%d chunks\n",
								filepath.Base(savePath), humanBytes(existing), reusable, len(meta.Chunks))
							_ = saveResumeMeta(metaPath, &meta)
						}
					}
				}
			}
		}
	}

	// Directory into a destination that already holds some of the files (no
	// .part.json of our own — a fresh copy over an older one, or the retry after
	// a final SHA mismatch): chunks fully backed by pre-existing bytes are
	// checked with SUM against the sender instead of being downloaded again.
	// Only on freshMeta: on a normal resume the not-done chunks are ours and
	// would just be read twice for nothing.
	var candidate []bool
	nCandidates := 0
	if freshMeta && sess.File.IsDir {
		candidate = preCovered(man, pre, chunkSize, len(meta.Chunks))
		for _, c := range candidate {
			if c {
				nCandidates++
			}
		}
		if nCandidates > 0 {
			fmt.Printf("found existing files — verifying %d/%d chunks against the sender\n", nCandidates, len(meta.Chunks))
		}
	}
	var sumUnsupported atomic.Bool
	var verifiedChunks atomic.Int64

	// Single files download into a .part next to the target; directories write
	// straight into the pre-created destination tree (no .part, no 2x space).
	var f *os.File
	if !sess.File.IsDir {
		var err error
		f, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR, 0644)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := f.Truncate(sess.File.Size); err != nil {
			return err
		}
	}

	pb := newProgressBar("recv", sess.File.Size)
	pb.stallNote = true
	defer pb.Stop() // error returns: don't leave a printer running into the retry
	remainingChunks := 0
	var resumedBytes int64
	for i := range meta.Chunks {
		if meta.Chunks[i].Done {
			resumedBytes += meta.Chunks[i].Length
			continue
		}
		remainingChunks++
	}
	// Set before the first Add starts the printer goroutine that reads it.
	pb.resumed = resumedBytes
	if resumedBytes > 0 {
		pb.Add(resumedBytes)
	}

	downloadChunk := func(sc net.Conn, br *bufio.Reader, dst io.WriterAt, ck chunkState) (err error) {
		// Roll progress back on failure so the retry's re-download of the same
		// bytes doesn't count them twice.
		var counted int64
		defer func() {
			if err != nil && counted > 0 {
				pb.Add(-counted)
			}
		}()
		if _, err := fmt.Fprintf(sc, "RANGE %d %d\n", ck.Offset, ck.Length); err != nil {
			return err
		}
		line, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "OK") {
			return fmt.Errorf("range not ok: %v", err)
		}
		remaining := ck.Length
		pos := ck.Offset
		buf := make([]byte, 1<<20)
		for remaining > 0 {
			n, err := br.Read(buf)
			if n > 0 {
				if int64(n) > remaining {
					n = int(remaining)
				}
				if _, werr := dst.WriteAt(buf[:n], pos); werr != nil {
					return werr
				}
				remaining -= int64(n)
				pos += int64(n)
				pb.Add(int64(n))
				counted += int64(n)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	// verifyChunk asks the sender for the SHA-256 of ck and compares it with the
	// bytes already on disk. same=false with err=nil means "differs, download".
	// A non-SUM reply is an older sender (it streams the whole file on unknown
	// commands): SUM gets disabled and the caller drops the connection.
	verifyChunk := func(sc net.Conn, br *bufio.Reader, local io.ReaderAt, ck chunkState) (bool, error) {
		if _, err := fmt.Fprintf(sc, "SUM %d %d\n", ck.Offset, ck.Length); err != nil {
			return false, err
		}
		h := sha256.New()
		_, lerr := io.Copy(h, io.NewSectionReader(local, ck.Offset, ck.Length))
		line, err := br.ReadString('\n')
		if err != nil {
			return false, err
		}
		remote, ok := strings.CutPrefix(strings.TrimSpace(line), "SUM ")
		if !ok {
			sumUnsupported.Store(true)
			return false, fmt.Errorf("sender does not support SUM")
		}
		return lerr == nil && remote == fmt.Sprintf("%x", h.Sum(nil)), nil
	}

	if remainingChunks > 0 {
		tasks := make(chan int, remainingChunks)
		for i := range meta.Chunks {
			if !meta.Chunks[i].Done {
				tasks <- i
			}
		}
		close(tasks)

		// One persistent connection per worker (reused across all of that
		// worker's chunks) instead of a fresh TCP connection per chunk. Relay
		// uses a single connection because the relay server pairs only one
		// waiter per session id at a time.
		workers := 4
		switch base.name {
		case transferModeReverse:
			workers = 6
		case transferModeRelay:
			// The built-in relay server pairs only one waiter per session id, so
			// it must stay single-connection. The Syncthing relay pool supports
			// many parallel sessions, so allow several workers there.
			if sess.Relay != "" || strings.HasPrefix(sess.Addr, "relay://") {
				workers = 1
			} else {
				workers = 4
			}
		}
		if workers > remainingChunks {
			workers = remainingChunks
		}
		if workers < 1 {
			workers = 1
		}

		var metaMu sync.Mutex
		lastMetaSave := time.Now()
		errCh := make(chan error, workers)

		const maxChunkRetries = 5

		// Each worker keeps one connection alive and reuses it for all of its
		// chunks (serveRanges on the sender handles repeated RANGE commands on a
		// single connection). On a transport error we drop the connection and
		// reconnect, retrying the current chunk — WriteAt makes re-downloading a
		// chunk idempotent. This avoids a reconnect storm on large files and
		// survives NAT port-mapping expiry, since the established flow keeps
		// running instead of needing a fresh mapping for every chunk.
		worker := func() error {
			// Destination: the shared .part handle for files (WriteAt is
			// concurrency-safe on *os.File), or a per-worker dirWriter whose
			// one-handle cache must not be shared across goroutines.
			var dst io.WriterAt = f
			var local io.ReaderAt = f
			if sess.File.IsDir {
				dw := newDirWriter(savePath, man)
				defer dw.Close()
				dst = dw
				vs := newDirSource(savePath, man)
				defer vs.Close()
				local = vs
			}
			var sc net.Conn
			var br *bufio.Reader
			var route *transferRoute
			closeConn := func() {
				if sc != nil {
					_, _ = fmt.Fprintf(sc, "DONE\n")
					sc.Close()
					sc, br = nil, nil
				}
			}
			defer closeConn()

			for idx := range tasks {
				if sc != nil && route != currentRoute() {
					closeConn()
				}
				metaMu.Lock()
				ck := meta.Chunks[idx]
				metaMu.Unlock()

				var lastErr error
				done := false
				for attempt := 0; attempt < maxChunkRetries && !done; attempt++ {
					if sc == nil {
						route = currentRoute()
						c, r, err := route.dial()
						if err != nil {
							lastErr = err
							failed(route)
							time.Sleep(time.Second)
							continue
						}
						sc, br = c, r
					}
					if candidate != nil && candidate[idx] && !sumUnsupported.Load() {
						same, err := verifyChunk(sc, br, local, ck)
						if err != nil {
							lastErr = err
							failed(route)
							sc.Close()
							sc, br = nil, nil
							continue
						}
						if same {
							pb.Add(ck.Length)
							verifiedChunks.Add(1)
							done = true
							continue
						}
					}
					if err := downloadChunk(sc, br, dst, ck); err != nil {
						lastErr = err
						failed(route)
						sc.Close()
						sc, br = nil, nil
						continue
					}
					done = true
				}
				if !done {
					return fmt.Errorf("chunk %d failed after %d attempts: %w", idx, maxChunkRetries, lastErr)
				}

				metaMu.Lock()
				meta.Chunks[idx].Done = true
				if time.Since(lastMetaSave) >= 2*time.Second {
					_ = saveResumeMeta(metaPath, &meta)
					lastMetaSave = time.Now()
				}
				metaMu.Unlock()
			}
			return nil
		}

		pb.Add(0) // start the printer so a slow first chunk shows "no data Ns"
		for i := 0; i < workers; i++ {
			go func() { errCh <- worker() }()
		}

		var firstErr error
		for i := 0; i < workers; i++ {
			if err := <-errCh; err != nil && firstErr == nil {
				firstErr = err
			}
		}
		// Save even on failure so the retry doesn't redo the last ~2s of chunks.
		_ = saveResumeMeta(metaPath, &meta)
		if debug && nCandidates > 0 {
			log.Printf("[recv] existing data: %d/%d candidate chunks matched, not re-downloaded", verifiedChunks.Load(), nCandidates)
		}
		if firstErr != nil {
			return firstErr
		}
	}
	pb.Finish()
	if sess.File.IsDir && verifiedChunks.Load() == int64(len(meta.Chunks)) {
		// Every chunk was just SHA-256-compared with the sender's bytes: the
		// whole-tree hash would only re-read both disks to confirm the same.
		_ = os.Remove(metaPath)
		fmt.Printf("\rall data already present and matches the sender — nothing downloaded\n%s %s\n", green("saved"), savePath)
		return nil
	}
	expected := sess.File.SHA256
	if expected == pendingSHAHex {
		// Sender deferred hashing to keep token generation fast; fetch the
		// real hash in-band (blocks until the sender's background hash is done).
		fmt.Println()
		t0 := time.Now()
		var hDone, hTotal atomic.Int64
		stopSpin := startSpinner("waiting for sender to finish hashing", func() string {
			s := time.Since(t0).Round(time.Second).String()
			if t := hTotal.Load(); t > 0 {
				d := hDone.Load()
				s = fmt.Sprintf("%s / %s (%.1f%%)  %s", humanBytes(d), humanBytes(t), float64(d)*100/float64(t), s)
			}
			return s
		})
		fetched, err := fetchSenderHash(getModeConn, func(d, t int64) { hDone.Store(d); hTotal.Store(t) })
		stopSpin()
		if err != nil {
			return fmt.Errorf("fetch sender hash: %w", err)
		}
		expected = fetched
	}
	var vsrc io.ReaderAt = f
	if sess.File.IsDir {
		vs := newDirSource(savePath, man)
		defer vs.Close()
		vsrc = vs
	}
	var vpb *progressBar
	if debug {
		vpb = newProgressBar("verify", sess.File.Size)
		vpb.Add(0)
		defer vpb.Stop()
		vsrc = countingReaderAt{vsrc, vpb}
	}
	sum, err := hashFileConcurrent(vsrc, sess.File.Size, 8<<20, hashWorkerCount())
	if err != nil {
		return err
	}
	if vpb != nil {
		vpb.Finish()
	}
	if sum != expected {
		_ = os.Remove(metaPath)
		if sess.File.IsDir {
			// Keep the tree — with .part.json gone the retry SUM-checks every
			// chunk against the sender and re-downloads only those that differ.
			return fmt.Errorf("sha mismatch (will re-download): got %s expected %s", sum, expected)
		}
		f.Close()
		if adopted {
			// We renamed the user's pre-existing file into tmpPath, so we must not
			// delete it. Preserve it under a .corrupt name (which also stops the
			// caller's retry from re-adopting it) and let the retry re-download.
			corruptPath := savePath + ".corrupt"
			_ = os.Remove(corruptPath)
			if err := os.Rename(tmpPath, corruptPath); err != nil {
				_ = os.Rename(tmpPath, savePath) // fall back to restoring the original name
			}
			return fmt.Errorf("sha mismatch; kept existing data as %s, will re-download: got %s expected %s",
				filepath.Base(corruptPath), sum, expected)
		}
		// Our own partial is bad; discard it so the retry starts clean.
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sha mismatch (discarded partial, will re-download): got %s expected %s", sum, expected)
	}
	if sess.File.IsDir {
		_ = os.Remove(metaPath)
		fmt.Printf("\r%s %s%s\n", green("saved"), savePath, strings.Repeat(" ", 20))
		return nil
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, savePath); err != nil {
		if err := copyFile(tmpPath, savePath); err != nil {
			return err
		}
	}
	_ = os.Remove(metaPath)
	fmt.Printf("\rsaved %s%s\n", savePath, strings.Repeat(" ", 20))
	return nil
}

func saveResumeMeta(path string, meta *resumeMeta) error {
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func connectDirectOnly(ctx context.Context, sess Session, token string, wantRange bool, debug bool) (net.Conn, string, error) {
	ss := sess
	ss.Relay = ""
	if strings.HasPrefix(ss.Addr, "relay://") {
		ss.Addr = ""
	}
	return connectToSession(ctx, ss, token, wantRange, debug)
}

func connectRelayOnly(ctx context.Context, sess Session, token string, wantRange bool, debug bool) (net.Conn, string, error) {
	ss := sess
	if ss.Relay == "" && strings.HasPrefix(ss.Addr, "relay://") {
		ss.Relay = ss.Addr
	}
	ss.Addr = ""
	ss.AltAddrs = nil
	return connectToSession(ctx, ss, token, wantRange, debug)
}

// progressBar never prints from Add: a printer goroutine redraws it. Printing
// inline from the transfer loop froze whole transfers on Windows — a mouse
// click in the console (QuickEdit selection) blocks console writes, so the
// worker holding outputMu blocked, the others queued behind it, sockets stopped
// being read and the sender stalled too. Now only the printer goroutine blocks.
type progressBar struct {
	label     string
	total     int64
	done      int64
	resumed   int64
	stallNote bool         // receiver: show "no data Ns" while the stream is stalled
	lastData  atomic.Int64 // unix nanos of the last positive Add
	start     time.Time
	once      sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	exited    chan struct{}
}

func newProgressBar(label string, total int64) *progressBar {
	return &progressBar{label: label, total: total}
}

func (p *progressBar) startPrinter() {
	p.start = time.Now()
	p.lastData.Store(p.start.UnixNano())
	p.stop = make(chan struct{})
	p.exited = make(chan struct{})
	go func() {
		defer close(p.exited)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		printed := int64(-1)
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				d := atomic.LoadInt64(&p.done)
				stalled := p.stallNote && time.Since(time.Unix(0, p.lastData.Load())) >= 5*time.Second
				if d != printed || stalled {
					p.printVal(d)
					printed = d
				}
			}
		}
	}()
}

func (p *progressBar) Add(n int64) {
	p.once.Do(p.startPrinter)
	atomic.AddInt64(&p.done, n)
	if n > 0 {
		p.lastData.Store(time.Now().UnixNano())
	}
}

// countingReaderAt feeds bytes read into a progress bar.
type countingReaderAt struct {
	r  io.ReaderAt
	pb *progressBar
}

func (c countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.pb.Add(int64(n))
	return n, err
}

func (p *progressBar) Write(b []byte) (int, error) {
	n := len(b)
	p.Add(int64(n))
	return n, nil
}

func (p *progressBar) printVal(done int64) {
	if p.total > 0 && done > p.total {
		done = p.total // a re-downloaded chunk can briefly over-count; clamp display
	}
	var pct float64
	if p.total > 0 {
		pct = float64(done) * 100 / float64(p.total)
	}
	elapsed := time.Since(p.start)
	fresh := done - p.resumed
	var speedStr string
	if fresh > 0 {
		speed := float64(fresh) / (elapsed.Seconds() + 1e-6)
		mbitSpeed := speed * 8 / 1e6
		speedStr = fmt.Sprintf("  %s/s (%.1f Mbit/s)", humanBytes(int64(speed)), mbitSpeed)
		remaining := p.total - done
		if remaining > 0 && speed > 0 {
			eta := time.Duration(float64(remaining)/speed) * time.Second
			if eta < time.Minute {
				speedStr += fmt.Sprintf("  ETA %ds", int(eta.Seconds()))
			} else if eta < time.Hour {
				speedStr += fmt.Sprintf("  ETA %dm%02ds", int(eta.Minutes()), int(eta.Seconds())%60)
			} else {
				speedStr += fmt.Sprintf("  ETA %dh%02dm", int(eta.Hours()), int(eta.Minutes())%60)
			}
		}
	}
	var resumeTag string
	if p.resumed > 0 && fresh == 0 {
		resumeTag = "  (resumed)"
	}
	if ld := p.lastData.Load(); p.stallNote && ld != 0 && done < p.total {
		if idle := time.Since(time.Unix(0, ld)); idle >= 5*time.Second {
			resumeTag += fmt.Sprintf("  no data %ds, waiting for sender", int(idle.Seconds()))
		}
	}
	line := fmt.Sprintf("\r%s %s / %s (%.1f%%)%s", cyan("["+p.label+"]"), humanBytes(done), humanBytes(p.total), pct, dim(speedStr+resumeTag))
	const minWidth = 80
	if visibleLen(line) < minWidth {
		line += strings.Repeat(" ", minWidth-visibleLen(line))
	}
	outputMu.Lock()
	fmt.Print(line)
	outputMu.Unlock()
}

func (p *progressBar) print() {
	p.printVal(atomic.LoadInt64(&p.done))
}

// Stop halts the printer goroutine (idempotent); Finish also prints the final line.
func (p *progressBar) Stop() {
	p.once.Do(func() { p.start = time.Now() }) // never started: nothing to stop
	p.stopOnce.Do(func() {
		if p.stop != nil {
			close(p.stop)
			<-p.exited
		}
	})
}

func (p *progressBar) Finish() {
	p.Stop()
	p.print()
	outputMu.Lock()
	fmt.Print("\n")
	outputMu.Unlock()
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func renderTokenQR(token string) (string, error) {
	code, err := qrcode.New(strings.TrimSpace(token), qrcode.Medium)
	if err != nil {
		return "", err
	}
	return code.ToSmallString(false), nil
}

// startSpinner draws msg with a spinner; extra (optional) appends live status.
func startSpinner(msg string, extra func() string) func() {
	frames := []string{"|", "/", "-", "\\"}
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		i := 0
		for {
			select {
			case <-done:
				outputMu.Lock()
				fmt.Print(clearLineStr)
				outputMu.Unlock()
				return
			case <-ticker.C:
				tail := ""
				if extra != nil {
					tail = extra()
				}
				outputMu.Lock()
				fmt.Printf("\r%s %s %s", msg, frames[i%len(frames)], tail)
				os.Stdout.Sync()
				outputMu.Unlock()
				i++
			}
		}
	}()
	return func() { close(done); time.Sleep(20 * time.Millisecond) }
}

// fetchSenderHash asks the sender for the file's SHA-256 over a fresh transfer
// connection (HASH command). Used when the token carried the pending all-zero
// hash; the reply read blocks until the sender's background hashing completes.
// "HASH +" asks for "WAIT <hashed> <total>" progress keepalives (reported via
// onWait); an older sender streams the file on that unknown command, so on an
// unexpected reply the next attempt falls back to plain "HASH".
func fetchSenderHash(getConn func() (net.Conn, *bufio.Reader, error), onWait func(done, total int64)) (string, error) {
	var lastErr error
	cmd := "HASH +\n"
	for attempt := 0; attempt < 3; attempt++ {
		c, br, err := getConn()
		if err != nil {
			lastErr = err
			time.Sleep(time.Second)
			continue
		}
		line := ""
		if _, err = io.WriteString(c, cmd); err == nil {
			for {
				line, err = br.ReadString('\n')
				if err != nil {
					break
				}
				f := strings.Fields(line)
				if len(f) == 0 || f[0] != "WAIT" {
					break
				}
				var done, total int64
				if len(f) == 3 {
					fmt.Sscan(f[1], &done)
					fmt.Sscan(f[2], &total)
					onWait(done, total)
				}
			}
		}
		_, _ = io.WriteString(c, "DONE\n")
		c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) == 2 && strings.EqualFold(parts[0], "HASH") {
			sum := strings.ToLower(parts[1])
			if raw, decErr := hex.DecodeString(sum); decErr == nil && len(raw) == 32 {
				return sum, nil
			}
		}
		lastErr = fmt.Errorf("unexpected hash reply: %q", strings.TrimSpace(line))
		cmd = "HASH\n"
	}
	return "", lastErr
}

func tuneTCP(c net.Conn) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		if pc, ok := c.(*preludedConn); ok {
			if t, ok := pc.Conn.(*net.TCPConn); ok {
				tcp = t
			}
		}
		if sc, ok := c.(*secureConn); ok {
			tuneTCP(sc.conn)
			return
		}
	}
	if tcp == nil {
		return
	}
	_ = tcp.SetReadBuffer(8 << 20)
	_ = tcp.SetWriteBuffer(8 << 20)
	_ = tcp.SetNoDelay(false)
}

func serveRanges(ac acceptedConn, filePath string, fm FileMeta, src *dirSource, dh *deferredHash, onProgress func(int64), debug bool) {
	tuneTCP(ac.conn)
	var r io.ReaderAt
	if src != nil {
		s := src.clone()
		defer s.Close()
		r = s
	} else {
		f, err := os.Open(filePath)
		if err != nil {
			return
		}
		defer f.Close()
		r = f
	}
	buf := make([]byte, 4<<20)
	firstCmd := true
	for {
		timeout := 30 * time.Second
		if firstCmd {
			timeout = 120 * time.Second
		}
		_ = ac.conn.SetReadDeadline(time.Now().Add(timeout))
		line, err := ac.reader.ReadString('\n')
		_ = ac.conn.SetReadDeadline(time.Time{})
		if err != nil {
			if debug && firstCmd {
				log.Printf("[send] read cmd failed %s: %v", ac.source, err)
			}
			return
		}
		firstCmd = false
		cmd := strings.TrimSpace(line)
		if cmd == "" {
			streamWholeFile(ac.conn, r, fm, onProgress)
			return
		}
		up := strings.ToUpper(cmd)
		if up == "DONE" {
			return
		}
		if up == "HASH" || up == "HASH +" {
			// Blocks until background hashing completes. The receiver's
			// secureConn read times out after 60s, so send WAIT keepalives
			// while a large file is still hashing; "HASH +" receivers get them
			// every second with progress ("WAIT <hashed> <total>").
			sum, err := fm.SHA256, error(nil)
			if dh != nil {
				every, progress := 20*time.Second, up == "HASH +"
				if progress {
					every = time.Second
				}
				var stopSpin func()
				select {
				case <-dh.done:
				default:
					// Spinner goroutine prints; this data path never does.
					stopSpin = startSpinner("receiver is waiting for the final hash", func() string {
						d := dh.hashed.Load()
						return fmt.Sprintf("%s / %s (%.1f%%)", humanBytes(d), humanBytes(dh.total), float64(d)*100/float64(dh.total+1))
					})
				}
				t := time.NewTicker(every)
				for waiting := true; waiting; {
					select {
					case <-dh.done:
						waiting = false
					case <-t.C:
						ka := "WAIT\n"
						if progress {
							ka = fmt.Sprintf("WAIT %d %d\n", dh.hashed.Load(), dh.total)
						}
						if _, werr := io.WriteString(ac.conn, ka); werr != nil {
							waiting = false
						}
					}
				}
				t.Stop()
				if stopSpin != nil {
					stopSpin()
				}
				select {
				case <-dh.done:
				default:
					return // receiver went away mid-wait
				}
				sum, err = dh.get()
			}
			if err != nil {
				_, _ = io.WriteString(ac.conn, "ERR hash\n")
				return
			}
			if _, err := io.WriteString(ac.conn, "HASH "+sum+"\n"); err != nil {
				return
			}
			continue
		}
		if up == "MANIFEST" {
			if src == nil || len(src.manGz) == 0 {
				_, _ = io.WriteString(ac.conn, "ERR nodir\n")
				return
			}
			if _, err := fmt.Fprintf(ac.conn, "MANIFEST %d\n", len(src.manGz)); err != nil {
				return
			}
			if _, err := ac.conn.Write(src.manGz); err != nil {
				return
			}
			continue
		}
		isSum := strings.HasPrefix(up, "SUM ")
		if !isSum && !strings.HasPrefix(up, "RANGE ") {
			streamWholeFile(ac.conn, r, fm, onProgress)
			return
		}
		parts := strings.Fields(cmd)
		if len(parts) != 3 {
			_, _ = io.WriteString(ac.conn, "ERR invalid\n")
			return
		}
		off, err1 := strconv.ParseInt(parts[1], 10, 64)
		ln, err2 := strconv.ParseInt(parts[2], 10, 64)
		if err1 != nil || err2 != nil || off < 0 || ln < 0 || off+ln > fm.Size {
			_, _ = io.WriteString(ac.conn, "ERR range\n")
			return
		}
		if isSum {
			// Receiver already has these bytes on disk; send only their hash.
			h := sha256.New()
			if _, err := io.CopyBuffer(h, io.NewSectionReader(r, off, ln), buf); err != nil {
				return
			}
			onProgress(ln) // shows on the sender's bar as handled, like the receiver's
			if _, err := fmt.Fprintf(ac.conn, "SUM %x\n", h.Sum(nil)); err != nil {
				return
			}
			continue
		}
		if _, err := io.WriteString(ac.conn, "OK\n"); err != nil {
			return
		}
		pos := off
		remaining := ln
		for remaining > 0 {
			chunk := int64(len(buf))
			if chunk > remaining {
				chunk = remaining
			}
			n, rerr := r.ReadAt(buf[:chunk], pos)
			if n > 0 {
				if _, werr := ac.conn.Write(buf[:n]); werr != nil {
					return
				}
				onProgress(int64(n))
				pos += int64(n)
				remaining -= int64(n)
			}
			if rerr != nil {
				return
			}
		}
	}
}

func streamWholeFile(conn net.Conn, r io.ReaderAt, fm FileMeta, onProgress func(int64)) {
	tuneTCP(conn)
	buf := make([]byte, 1<<20)
	pos := int64(0)
	for pos < fm.Size {
		chunk := int64(len(buf))
		if chunk > fm.Size-pos {
			chunk = fm.Size - pos
		}
		n, err := r.ReadAt(buf[:chunk], pos)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return
			}
			onProgress(int64(n))
			pos += int64(n)
		}
		if err != nil {
			return
		}
	}
}

type preludedConn struct {
	net.Conn
	buf *bytes.Reader
}

func (p *preludedConn) Read(b []byte) (int, error) {
	if p.buf != nil && p.buf.Len() > 0 {
		n, err := p.buf.Read(b)
		if err == io.EOF {
			p.buf = nil
			return n, nil
		}
		return n, err
	}
	return p.Conn.Read(b)
}

func connectToSession(ctx context.Context, sess Session, token string, wantRange bool, debug bool) (net.Conn, string, error) {
	if debug {
		log.Printf("[recv] connectToSession: direct candidates building, relay=%q, st-relays=%d st-id=%v", sess.Relay, len(sess.STRelays), sess.STDeviceID != "")
	}
	var directCandidates []string
	selfIPs := map[string]struct{}{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				selfIPs[ip.String()] = struct{}{}
			}
		}
	}
	if sess.Addr != "" && !strings.HasPrefix(sess.Addr, "relay://") {
		host, port, _ := net.SplitHostPort(sess.Addr)
		if host != "" {
			if _, ok := selfIPs[host]; !ok {
				directCandidates = append(directCandidates, net.JoinHostPort(host, port))
			}
		}
	}
	for _, alt := range sess.AltAddrs {
		if alt == "" || strings.HasPrefix(alt, "relay://") {
			continue
		}
		host, port, _ := net.SplitHostPort(alt)
		if host == "" {
			continue
		}
		if _, ok := selfIPs[host]; ok {
			continue
		}
		directCandidates = append(directCandidates, net.JoinHostPort(host, port))
	}
	type result struct {
		conn net.Conn
		via  string
		err  error
	}
	results := make(chan result, len(directCandidates)+3)
	connCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	tryDirect := func(addr string) {
		dialer := net.Dialer{Timeout: 4 * time.Second}
		c, err := dialContextFallback(connCtx, &dialer, "tcp", addr)
		if err != nil {
			results <- result{err: err}
			return
		}
		tuneTCP(c)
		if err := sendTokenLine(c, token); err != nil {
			c.Close()
			results <- result{err: err}
			return
		}
		if wantRange {
			results <- result{conn: c, via: fmt.Sprintf("direct %s", addr)}
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var first [1]byte
		n, err := c.Read(first[:])
		_ = c.SetReadDeadline(time.Time{})
		if err != nil || n == 0 {
			c.Close()
			results <- result{err: fmt.Errorf("no data after token from %s: %v", addr, err)}
			return
		}
		pc := &preludedConn{Conn: c, buf: bytes.NewReader(first[:1])}
		results <- result{conn: pc, via: fmt.Sprintf("direct %s", addr)}
	}
	for _, addr := range directCandidates {
		a := addr
		go tryDirect(a)
	}

	relayAdvert := sess.Relay
	if relayAdvert == "" && strings.HasPrefix(sess.Addr, "relay://") {
		relayAdvert = sess.Addr
	}
	if relayAdvert != "" {
		go func() {
			parts := strings.SplitN(relayAdvert, "/", 4)
			if len(parts) < 4 {
				results <- result{err: fmt.Errorf("invalid relay addr: %s", relayAdvert)}
				return
			}
			relayHost := parts[2]
			id := parts[3]
			dialer := net.Dialer{Timeout: 10 * time.Second}
			rc, err := dialContextFallback(connCtx, &dialer, "tcp", relayHost)
			if err != nil {
				results <- result{err: err}
				return
			}
			tuneTCP(rc)
			if _, err := fmt.Fprintf(rc, "CONNECT %s\n", id); err != nil {
				rc.Close()
				results <- result{err: err}
				return
			}
			br := bufio.NewReader(rc)
			resp, err := br.ReadString('\n')
			if err != nil || !strings.HasPrefix(resp, "OK") {
				rc.Close()
				results <- result{err: fmt.Errorf("relay connect failed: %v", err)}
				return
			}
			if err := sendTokenLine(rc, token); err != nil {
				rc.Close()
				results <- result{err: err}
				return
			}
			if wantRange {
				results <- result{conn: rc, via: fmt.Sprintf("relay %s", relayHost)}
				return
			}
			_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
			var first [1]byte
			n, err := rc.Read(first[:])
			_ = rc.SetReadDeadline(time.Time{})
			if err != nil || n == 0 {
				rc.Close()
				results <- result{err: fmt.Errorf("no data after token via relay %s: %v", relayHost, err)}
				return
			}
			pc := &preludedConn{Conn: rc, buf: bytes.NewReader(first[:1])}
			results <- result{conn: pc, via: fmt.Sprintf("relay %s", relayHost)}
		}()
	}

	phase1Count := len(directCandidates)
	if relayAdvert != "" {
		phase1Count++
	}
	var firstErr error
	for i := 0; i < phase1Count; i++ {
		res := <-results
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		cancel()
		// Close any other candidates that also succeed, so they don't sit open
		// on the sender until its first-command timeout expires.
		go func(remaining int) {
			for j := 0; j < remaining; j++ {
				if r := <-results; r.conn != nil {
					r.conn.Close()
				}
			}
		}(phase1Count - i - 1)
		return res.conn, res.via, nil
	}
	if firstErr == nil {
		firstErr = errors.New("no reachable address")
	}
	return nil, "", firstErr
}
