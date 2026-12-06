package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	gateway "github.com/jackpal/gateway"
	natpmp "github.com/jackpal/go-nat-pmp"
	"github.com/nbd-wtf/go-nostr"
	synnat "github.com/syncthing/syncthing/lib/nat"
	synupnp "github.com/syncthing/syncthing/lib/upnp"
)

// recvCmd runs the receiver workflow using parsed options.
func recvCmd(opts RecvOptions) {
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		fmt.Println("error: -recv requires a token")
		os.Exit(2)
	}

	sess, sessionKey, longToken, err := parseAnyToken(token, opts.Debug)
	if err != nil {
		if looksLikeShortToken(token) {
			log.Fatalf("short token could not be resolved via Nostr; use the long token fallback: %v", err)
		}
		log.Fatalf("invalid token: %v", err)
	}
	if opts.Debug {
		log.Printf("[recv] token verified; addr=%s alt=%v relay=%s file=%s size=%d nostr=%v st-relays=%d", sess.Addr, sess.AltAddrs, sess.Relay, sess.File.Name, sess.File.Size, sess.NostrPubKey != "", len(sess.STRelays))
	}

	recvControlSK := ""
	if sess.NostrPubKey != "" {
		recvControlSK = nostr.GeneratePrivateKey()
	}
	publishControl := func(phase string, addrs []string) {
		if recvControlSK == "" || sess.NostrPubKey == "" {
			return
		}
		pubCtx, pubCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer pubCancel()
		if err := nostrPublishResponse(pubCtx, recvControlSK, sess.NostrPubKey, sessionKey, addrs, phase, opts.Debug); err != nil && opts.Debug {
			log.Printf("[nostr] publish control phase %s failed: %v", phase, err)
		}
	}

	// Show file info and prompt BEFORE background tasks (so debug logs don't cover the prompt)
	// Sanitize filename to prevent path traversal attacks
	sess.File.Name = filepath.Base(sess.File.Name)
	if sess.File.Name == "." || sess.File.Name == ".." || sess.File.Name == string(filepath.Separator) {
		log.Fatalf("invalid filename in token")
	}

	fmt.Printf("%s (%s)\n", sess.File.Name, humanBytes(sess.File.Size))
	savePath := opts.OutPath
	if savePath == "" {
		fmt.Printf("save as (press enter to use '%s'): ", sess.File.Name)
		inp, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		inp = strings.TrimSpace(inp)
		if inp == "" {
			savePath = sess.File.Name
		} else {
			savePath = inp
		}
	}
	// A path ending in a separator, or naming an existing directory, means
	// "save into this directory under the original name" — no need to spell
	// out the filename after the slash.
	if strings.HasSuffix(savePath, "/") || strings.HasSuffix(savePath, "\\") {
		if err := os.MkdirAll(savePath, 0755); err != nil {
			log.Fatalf("create output directory: %v", err)
		}
	}
	if st, err := os.Stat(savePath); err == nil && st.IsDir() {
		// Directory transfers write straight into savePath, so on a resume
		// re-run the target dir already exists WITH a .part.json next to it —
		// that's our own partial download, not a "save into" destination.
		// A drive root ("e:\") as a directory target means disk-to-disk: write
		// the tree straight into it rather than into "e:\<name>".
		writeHere := false
		if sess.File.IsDir {
			if _, err := os.Stat(savePath + ".part.json"); err == nil {
				writeHere = true
			}
			if abs, err := filepath.Abs(savePath); err == nil && filepath.Dir(abs) == abs {
				writeHere = true
			}
		}
		if !writeHere {
			savePath = filepath.Join(savePath, sess.File.Name)
		}
	}

	// Context for background NAT-mapping refresh; cancelled when recv returns.
	mapRefreshCtx, mapRefreshCancel := context.WithCancel(context.Background())
	defer mapRefreshCancel()

	// Show spinner while setting up
	var spinStop func()
	spinStop = startSpinner("connecting", nil)

	// --- Start everything in parallel ---

	// 1. Nostr fetch (background) — adds extra addresses
	type nostrResult struct {
		addrs      []string
		relay      string
		stDeviceID string
		stRelays   []string
	}
	nostrCh := make(chan nostrResult, 1)
	if sess.NostrPubKey != "" {
		go func() {
			fetchCtx, fetchCancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer fetchCancel()
			msg, err := nostrFetchAddrs(fetchCtx, sess.NostrPubKey, sessionKey, opts.Debug)
			if err == nil && msg != nil {
				nostrCh <- nostrResult{msg.Addrs, msg.Relay, msg.STDeviceID, msg.STRelays}
			} else {
				if opts.Debug && err != nil {
					log.Printf("[nostr] fetch failed (non-fatal): %v", err)
				}
				nostrCh <- nostrResult{}
			}
		}()
	} else {
		nostrCh <- nostrResult{}
	}

	// 2. Reverse listener (start immediately, NAT mapping in background)
	var reverseConns chan net.Conn
	var revLn net.Listener
	type mappedAddr struct {
		addr    string
		release func()
	}
	mappedAddrsCh := make(chan []mappedAddr, 1)

	if sess.NostrPubKey != "" {
		var revErr error
		ensureFirewallRule(opts.Debug)
		revLn, revErr = net.Listen("tcp", ":0")
		if revErr == nil {
			_, revPortStr, _ := net.SplitHostPort(revLn.Addr().String())
			revPort, _ := strconv.Atoi(revPortStr)

			// Start accepting connections immediately (before NAT mapping)
			reverseConns = make(chan net.Conn, 32)
			go func() {
				for {
					c, err := revLn.Accept()
					if err != nil {
						return
					}
					if err := sendTokenLine(c, longToken); err != nil {
						c.Close()
						continue
					}
					tuneTCP(c)
					sc, err := newSecureConn(c, c, sessionKey, false)
					if err != nil {
						c.Close()
						continue
					}
					select {
					case reverseConns <- sc:
						if opts.Debug {
							log.Printf("[nostr] reverse connection from %s ready", c.RemoteAddr())
						}
					default:
						sc.Close()
					}
				}
			}()

			// NAT-PMP + UPnP mapping in background
			go func() {
				revAddr := chooseAdvertisedAddr(revLn.Addr().String())
				var addrs []mappedAddr
				seen := map[string]struct{}{}
				var addrMu sync.Mutex // protects seen and addrs across parallel goroutines
				addUniqueAddr := func(a string, rel func()) {
					addrMu.Lock()
					defer addrMu.Unlock()
					if _, ok := seen[a]; !ok {
						seen[a] = struct{}{}
						addrs = append(addrs, mappedAddr{a, rel})
					}
				}

				// Local addresses
				addUniqueAddr(revAddr, nil)
				if ifaces, err := net.Interfaces(); err == nil {
					for _, iface := range ifaces {
						if iface.Flags&net.FlagUp == 0 {
							continue
						}
						ifAddrs, _ := iface.Addrs()
						for _, a := range ifAddrs {
							if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
								addUniqueAddr(net.JoinHostPort(ipnet.IP.String(), revPortStr), nil)
							}
						}
					}
				}

				// NAT-PMP (parallel with UPnP)
				var natWg sync.WaitGroup
				natWg.Add(1)
				go func() {
					defer natWg.Done()
					if gw, err := gateway.DiscoverGateway(); err == nil {
						if opts.Debug {
							log.Printf("[recv][natpmp] discovered gateway %s", gw.String())
						}
						client := natpmp.NewClientWithTimeout(gw, 3*time.Second)
						if client != nil {
							if opts.Debug {
								log.Printf("[recv][natpmp] requesting mapping: internal=%d external=%d", revPort, revPort)
							}
							if res, err := client.AddPortMapping("tcp", revPort, revPort, 3600); err == nil {
								if ext, err := client.GetExternalAddress(); err == nil {
									externalIP := net.IP(ext.ExternalIPAddress[:]).String()
									mapped := net.JoinHostPort(externalIP, strconv.Itoa(int(res.MappedExternalPort)))
									addUniqueAddr(mapped, func() {
										client.AddPortMapping("tcp", revPort, int(res.MappedExternalPort), 0)
									})
									go natpmpRefreshLoop(mapRefreshCtx, client, revPort, 3600)
									if opts.Debug {
										log.Printf("[recv][natpmp] mapped %s", mapped)
									}
								} else if opts.Debug {
									log.Printf("[recv][natpmp] GetExternalAddress failed: %v", err)
								}
							} else if opts.Debug {
								log.Printf("[recv][natpmp] AddPortMapping failed: %v", err)
							}
						}
					} else if opts.Debug {
						log.Printf("[recv][natpmp] gateway discovery failed: %v", err)
					}
				}()

				// UPnP (parallel with NAT-PMP)
				natWg.Add(1)
				go func() {
					defer natWg.Done()
					upnpCtx, upnpCancel := context.WithTimeout(context.Background(), 10*time.Second)
					if opts.Debug {
						log.Printf("[recv][upnp] discovering IGDs (timeout 10s)")
					}
					upnpDevs := synupnp.Discover(upnpCtx, 0, 4*time.Second)
					upnpCancel()
					for _, dev := range upnpDevs {
						if !dev.SupportsIPVersion(synnat.IPv4Only) {
							continue
						}
						mapCtx, mapCancel := context.WithTimeout(context.Background(), 5*time.Second)
						extPort, err := dev.AddPortMapping(mapCtx, synnat.TCP, revPort, revPort, "litedrop-recv", 3600*time.Second)
						mapCancel()
						if err != nil {
							if opts.Debug {
								log.Printf("[recv][upnp] AddPortMapping failed: %v", err)
							}
							continue
						}
						ipCtx, ipCancel := context.WithTimeout(context.Background(), 3*time.Second)
						externalIP, err := dev.GetExternalIPv4Address(ipCtx)
						ipCancel()
						if err != nil || externalIP == nil || externalIP.IsUnspecified() {
							if opts.Debug {
								log.Printf("[recv][upnp] GetExternalIPv4Address failed: %v", err)
							}
							continue
						}
						m := net.JoinHostPort(externalIP.String(), strconv.Itoa(extPort))
						go upnpRefreshLoop(mapRefreshCtx, dev, revPort, 3600*time.Second)
						addUniqueAddr(m, func(d synnat.Device, ep int) func() {
							return func() {
								releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
								defer releaseCancel()
								if deleter, ok := d.(interface {
									DeletePortMapping(context.Context, synnat.Protocol, int) error
								}); ok {
									deleter.DeletePortMapping(releaseCtx, synnat.TCP, ep)
								} else {
									d.AddPortMapping(releaseCtx, synnat.TCP, revPort, ep, "litedrop-clear", 0)
								}
							}
						}(dev, extPort))
						if opts.Debug {
							log.Printf("[recv][upnp] mapped %s via %s", m, dev.ID())
						}
					}
					if len(upnpDevs) == 0 && opts.Debug {
						log.Printf("[recv][upnp] no devices discovered")
					}
				}()

				natWg.Wait()
				mappedAddrsCh <- addrs
			}()
		} else {
			if opts.Debug {
				log.Printf("[nostr] failed to start reverse listener: %v", revErr)
			}
			mappedAddrsCh <- nil
		}
	} else {
		mappedAddrsCh <- nil
	}

	// 4. Collect Nostr results (non-blocking — should already be done by now)
	select {
	case nr := <-nostrCh:
		for _, addr := range nr.addrs {
			if addr == sess.Addr {
				continue
			}
			dup := false
			for _, ea := range sess.AltAddrs {
				if ea == addr {
					dup = true
					break
				}
			}
			if !dup {
				sess.AltAddrs = append(sess.AltAddrs, addr)
			}
		}
		if nr.relay != "" && sess.Relay == "" {
			sess.Relay = nr.relay
		}
		// Merge Syncthing relay info from Nostr (supplements or replaces token data)
		if nr.stDeviceID != "" && sess.STDeviceID == "" {
			sess.STDeviceID = nr.stDeviceID
			sess.STRelays = nr.stRelays
		} else if nr.stDeviceID != "" && len(nr.stRelays) > len(sess.STRelays) {
			sess.STRelays = nr.stRelays
		}
	case <-time.After(2 * time.Second):
		if opts.Debug {
			log.Printf("[recv] Nostr fetch not ready after 2s, proceeding without")
		}
	}

	// 5. Wait reverse mapped addresses (needed if we switch to reverse mode)
	var cleanupMappedAddrs []mappedAddr
	select {
	case cleanupMappedAddrs = <-mappedAddrsCh:
	case <-time.After(12 * time.Second):
		if opts.Debug {
			log.Printf("[recv] reverse mapped addresses not ready after 12s")
		}
	}

	// Defer cleanup of NAT mappings and reverse listener
	defer func() {
		if revLn != nil {
			revLn.Close()
		}
		for _, ma := range cleanupMappedAddrs {
			if ma.release != nil {
				ma.release()
			}
		}
	}()

	if spinStop != nil {
		spinStop()
	}

	// tryMode checks that a mode actually reaches the sender's RANGE protocol
	// (a bare TCP accept isn't enough: something else can accept and hang up)
	// and tells the sender what's happening via Nostr.
	tryMode := func(mode string) bool {
		fmt.Printf("Trying %s mode...\n", mode)
		stop := startSpinner("connecting", nil)
		defer stop()
		switch mode {
		case transferModeDirect:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			c, _, err := connectDirectOnly(ctx, sess, longToken, true, opts.Debug)
			cancel()
			if err == nil {
				var sc net.Conn
				if sc, err = newSecureConn(c, c, sessionKey, false); err != nil {
					c.Close()
				} else {
					err = probeRange(sc)
				}
			}
			if err != nil {
				if opts.Debug {
					log.Printf("[recv] direct failed: %v", err)
				}
				publishControl("direct_fail", nil)
				return false
			}
			publishControl("direct_ok", nil)
			return true
		case transferModeReverse:
			if reverseConns == nil {
				return false
			}
			var revAddrs []string
			for _, ma := range cleanupMappedAddrs {
				revAddrs = append(revAddrs, ma.addr)
			}
			if len(revAddrs) > 0 {
				if opts.Debug {
					log.Printf("[nostr] listening for reverse connections on %v", revAddrs)
				}
				publishControl("reverse_addrs", revAddrs)
			}
			select {
			case rc, ok := <-reverseConns:
				if ok && probeRange(rc) == nil {
					publishControl("reverse_ok", nil)
					return true
				}
			case <-time.After(25 * time.Second):
				if opts.Debug {
					log.Printf("[recv] reverse wait timeout")
				}
			}
			return false
		default:
			publishControl("switch_relay", nil)
			return true
		}
	}

	modes := []string{transferModeDirect, transferModeReverse, transferModeRelay}
	if opts.Mode != "" {
		modes = []string{opts.Mode} // forced: no fallback, just retries
	}
	const maxRecvRetries = 3
	for mi, attempt := 0, 1; ; {
		mode := modes[mi]
		last := mi == len(modes)-1
		if !tryMode(mode) && !last {
			fmt.Printf("%s mode failed\n", mode)
			mi++
			continue
		}
		fmt.Printf("Transfer mode: %s\n", mode)
		err := receiveChunksWithResume(sess, longToken, sessionKey, savePath, opts.Debug, reverseConns, nil, mode)
		if err == nil {
			break
		}
		if !last {
			// Resume state is on disk, so the next mode continues where this one stopped.
			fmt.Fprintf(os.Stderr, "\nreceive error in %s mode: %v — trying next mode\n", mode, err)
			mi++
			continue
		}
		if attempt >= maxRecvRetries {
			log.Fatalf("receive: %v (after %d attempts)", err, attempt)
		}
		fmt.Fprintf(os.Stderr, "\nreceive error: %v — retrying in 5s (attempt %d/%d)...\n", err, attempt, maxRecvRetries)
		attempt++
		time.Sleep(5 * time.Second)
	}
}

// probeRange does a zero-length RANGE round-trip on a secure conn and closes it.
func probeRange(sc net.Conn) error {
	defer sc.Close()
	t := time.AfterFunc(15*time.Second, func() { sc.Close() })
	defer t.Stop()
	if _, err := io.WriteString(sc, "RANGE 0 0\n"); err != nil {
		return err
	}
	line, err := bufio.NewReader(sc).ReadString('\n')
	if err != nil {
		return fmt.Errorf("range probe: %w", err)
	}
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "OK") {
		return fmt.Errorf("range probe: sender replied %q", strings.TrimSpace(line))
	}
	_, _ = io.WriteString(sc, "DONE\n")
	return nil
}
