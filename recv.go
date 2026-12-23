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
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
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
	publishControl := func(ctx context.Context, phase string, addrs []string) {
		if recvControlSK == "" || sess.NostrPubKey == "" {
			return
		}
		pubCtx, pubCancel := context.WithTimeout(ctx, 15*time.Second)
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

	fmt.Printf("%s  %s  %s  %s  %s\n\n", bold("litedrop "+version), dim("|"), cyan("recv"), bold(sess.File.Name), dim(humanBytes(sess.File.Size)))
	savePath := opts.OutPath
	if savePath == "" {
		fmt.Printf("save to [%s]: ", bold(sess.File.Name))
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

	reverseCtx, stopReverse := context.WithCancel(context.Background())
	defer stopReverse()
	peerCtx, stopPeer := context.WithCancel(context.Background())
	defer stopPeer()

	// Show spinner while setting up
	spinStop := startSpinner("connecting", nil)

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

	// Reverse mapping runs independently of direct TCP and ICE.
	var reverseConns chan net.Conn
	var revLn net.Listener
	firewallWarn := ""
	if sess.NostrPubKey != "" && (opts.Mode == "" || opts.Mode == transferModeReverse) {
		firewallWarn = ensureFirewallRule(opts.Debug)
		revLn, err = net.Listen("tcp", ":0")
		if err == nil {
			defer revLn.Close()
			cleanup := make(chan func())
			defer func() {
				select {
				case release := <-cleanup:
					if release != nil {
						release()
					}
				default:
				}
			}()
			reverseConns = make(chan net.Conn, 32)
			go func() {
				defer close(reverseConns)
				for {
					c, err := revLn.Accept()
					if err != nil {
						return
					}
					sc, err := clientStream(c, longToken, sessionKey)
					if err != nil {
						continue
					}
					select {
					case reverseConns <- sc:
					default:
						sc.Close()
					}
				}
			}()
			go func() {
				primary := chooseAdvertisedAddr(revLn.Addr().String())
				addresses, _, _ := gatherAltAddrs(primary, revLn, opts.Debug, true)
				go publishControl(reverseCtx, "reverse_addrs", addresses)
				maps, release := discoverPortMappings(revLn.Addr().(*net.TCPAddr).Port, opts.Debug, false)
				if len(maps) > 0 && reverseCtx.Err() == nil {
					for _, m := range maps {
						addresses = append(addresses, m.Addr)
					}
					go publishControl(reverseCtx, "reverse_addrs", addresses)
				}
				select {
				case cleanup <- release:
				case <-reverseCtx.Done():
					if release != nil {
						release()
					}
				}
			}()
		} else if opts.Debug {
			log.Printf("[reverse] %v", err)
		}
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

	dialMode := func(mode string) (net.Conn, *bufio.Reader, error) {
		switch mode {
		case transferModeDirect:
			c, _, err := connectDirectOnly(context.Background(), sess, longToken, true, opts.Debug)
			if err != nil {
				return nil, nil, err
			}
			tuneTCP(c)
			sec, err := newSecureConn(c, c, sessionKey, false)
			if err != nil {
				c.Close()
				return nil, nil, err
			}
			return sec, bufio.NewReader(sec), nil
		case transferModeReverse:
			if reverseConns == nil {
				return nil, nil, fmt.Errorf("reverse mode selected but reverse channel is not available")
			}
			select {
			case rc, ok := <-reverseConns:
				if !ok {
					return nil, nil, net.ErrClosed
				}
				return rc, bufio.NewReader(rc), nil
			case <-time.After(30 * time.Second):
				return nil, nil, fmt.Errorf("timeout waiting reverse connection")
			}
		case transferModeRelay:
			if sess.Relay != "" || strings.HasPrefix(sess.Addr, "relay://") {
				c, _, err := connectRelayOnly(context.Background(), sess, longToken, true, opts.Debug)
				if err != nil {
					return nil, nil, err
				}
				tuneTCP(c)
				sec, err := newSecureConn(c, c, sessionKey, false)
				if err != nil {
					c.Close()
					return nil, nil, err
				}
				return sec, bufio.NewReader(sec), nil
			}
			if len(sess.STRelays) > 0 && sess.STDeviceID != "" {
				stCtx, stCancel := context.WithTimeout(context.Background(), 20*time.Second)
				stConn, err := stReceiverConnect(stCtx, sess.STRelays, sess.STDeviceID, opts.Debug)
				stCancel()
				if err != nil {
					return nil, nil, fmt.Errorf("relay mode failed: %w", err)
				}
				sec, err := clientStream(stConn, longToken, sessionKey)
				if err != nil {
					return nil, nil, err
				}
				return sec, bufio.NewReader(sec), nil
			}
			return nil, nil, fmt.Errorf("relay mode selected but no relay endpoints are available")
		default:
			return nil, nil, fmt.Errorf("unknown transfer mode: %s", mode)
		}
	}

	routeFor := func(mode string) *transferRoute {
		return &transferRoute{mode, func() (net.Conn, *bufio.Reader, error) { return dialMode(mode) }}
	}
	base := routeFor(opts.Mode)
	var upgrade *directRoutes
	if opts.Mode == "" {
		base = routeFor(transferModeRelay)
		if sess.Relay == "" && !strings.HasPrefix(sess.Addr, "relay://") && (len(sess.STRelays) == 0 || sess.STDeviceID == "") {
			base = routeFor(transferModeDirect)
		}
		upgrade = new(directRoutes)
		ready := make(chan struct{}, 1)
		probe := func(route *transferRoute) {
			c, _, err := route.dial()
			if err == nil {
				err = probeRange(c)
			}
			if err != nil {
				if opts.Debug {
					log.Printf("[recv] %s probe failed: %v", route.name, err)
				}
				return
			}
			if upgrade.offer(route) {
				if route.name != transferModeReverse && revLn != nil {
					stopReverse()
					revLn.Close()
					go func() {
						for c := range reverseConns {
							c.Close()
						}
					}()
				}
				if route.name == transferModeDirect || route.name == transferModeReverse {
					stopPeer()
				}
				if opts.Debug {
					log.Printf("[recv] verified direct path: %s", route.name)
				}
				select {
				case ready <- struct{}{}:
				default:
				}
			}
		}
		go probe(routeFor(transferModeDirect))
		if reverseConns != nil {
			go probe(routeFor(transferModeReverse))
		}
		if sess.NostrPubKey != "" {
			startPeer(peerCtx, recvControlSK, sess.NostrPubKey, sessionKey, nil, opts.Debug, func(mode string, open func() (net.Conn, error)) {
				probe(&transferRoute{mode, func() (net.Conn, *bufio.Reader, error) {
					c, err := open()
					if err != nil {
						return nil, nil, err
					}
					sc, err := clientStream(c, longToken, sessionKey)
					if err != nil {
						return nil, nil, err
					}
					return sc, bufio.NewReader(sc), nil
				}})
			}, nil)
		}
		if upgrade.current() == nil {
			select {
			case <-ready:
			case <-time.After(30 * time.Second):
			}
		}
	}
	spinStop()
	printFirewallWarning(firewallWarn)
	for attempt := 1; ; attempt++ {
		name := base.name
		selected := upgrade.current()
		if selected != nil {
			name = selected.name
		}
		fmt.Printf("%s %s\n", green("connected"), dim("("+name+")"))
		err := receiveChunksWithResume(sess, savePath, opts.Debug, base, upgrade)
		if err == nil {
			return
		}
		if selected != nil {
			upgrade.drop(selected)
		}
		if attempt >= 3 {
			log.Fatalf("receive: %v (after %d attempts)", err, attempt)
		}
		fmt.Fprintf(os.Stderr, "\n%s\n", yellow(fmt.Sprintf("receive error: %v — retrying in 5s...", err)))
		time.Sleep(5 * time.Second)
	}
}

func clientStream(c net.Conn, token string, key []byte) (net.Conn, error) {
	tuneTCP(c)
	if err := sendTokenLine(c, token); err != nil {
		c.Close()
		return nil, err
	}
	sc, err := newSecureConn(c, c, key, false)
	if err != nil {
		c.Close()
		return nil, err
	}
	return sc, nil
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
