package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// sendCmd runs the sender workflow using the provided options.
func sendCmd(opts SendOptions) {
	path := strings.TrimSpace(opts.Path)
	if path == "" {
		fmt.Println("error: -send requires a file or directory path")
		os.Exit(2)
	}

	// Status spinner — start immediately before any heavy work
	var spinStop func()
	spinStop = startSpinner("preparing", func() string {
		if n := scanEntries.Load(); n > 0 {
			return fmt.Sprintf("scanned %d entries, %s", n, humanBytes(scanBytes.Load()))
		}
		return ""
	})

	// Short token: local randomness plus a scrypt stretch (~50 ms). Generated
	// first because the web capability segment is derived from it.
	shortToken := ""
	shortID := ""
	shortKey := []byte{}
	idPart, idErr := randomShortTokenChars(shortTokenIDChars)
	if idErr == nil {
		keyPart, keyErr := randomShortTokenChars(shortTokenKeyChars)
		if keyErr == nil {
			shortID = idPart
			shortToken = groupToken(shortID+keyPart, shortTokenGroupSize)
			shortKey = shortTokenKey(shortID, keyPart)
		}
	}

	var activityMu sync.Mutex
	lastActivity := time.Now()
	// HTTP fallback traffic only resets the idle timer; it must not move the
	// litedrop progress bar, which tracks the token path.
	markWebActivity := func(int64) {
		activityMu.Lock()
		lastActivity = time.Now()
		activityMu.Unlock()
	}

	// --- Parallel startup: prepare file + network setup concurrently ---
	type prepareResult struct {
		srcPath string
		src     *dirSource // non-nil for directory transfers
		fm      FileMeta
		dh      *deferredHash
		err     error
	}
	prepareCh := make(chan prepareResult, 1)

	type netResult struct {
		ln          net.Listener
		primaryAddr string
		altAddrs    []string
		altNotes    []string
		release     func()
		relayAddr   string
		relayAdvert string
		relayID     string
		// Syncthing relay
		stDeviceID    string   // hex
		stRelays      []string // addresses joined
		stStartAccept func(ctx context.Context) <-chan net.Conn
		firewallWarn  string
		err           error
	}
	netCh := make(chan netResult, 1)

	// 1) Prepare source in background: stat/manifest walk only, hashing is
	// deferred — both files and directories return fast, nothing is archived.
	go func() {
		if opts.Debug {
			log.Printf("[send] preparing %s ...", path)
		}
		srcPath, src, fm, dh, err := prepareFile(path, opts.All, opts.Debug)
		if opts.Debug && err == nil {
			log.Printf("[send] prepared %s (%s)", fm.Name, humanBytes(fm.Size))
		}
		prepareCh <- prepareResult{srcPath, src, fm, dh, err}
	}()

	// 2) Network setup in background (listener, NAT, relay, ST relay — all parallel)
	go func() {
		firewallWarn := ensureFirewallRule(opts.Debug)
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", opts.Port))
		if err != nil {
			netCh <- netResult{err: fmt.Errorf("listen: %w", err)}
			return
		}
		listenAddr := ln.Addr().String()
		primaryAddr := chooseAdvertisedAddr(listenAddr)
		if opts.Debug {
			log.Printf("[send] listener bound to %s advertised as %s", listenAddr, primaryAddr)
		}

		// Run NAT/litedrop-relay and ST relay in parallel
		var altAddrs []string
		var altNotes []string
		var release func()
		var relayAddr, relayAdvert, relayID string
		var stDeviceID string
		var stRelays []string
		var stStartAccept func(ctx context.Context) <-chan net.Conn

		var netWg sync.WaitGroup

		// (a) NAT mapping + litedrop relay
		netWg.Add(1)
		go func() {
			defer netWg.Done()
			altAddrs, altNotes, release = gatherAltAddrs(primaryAddr, ln, opts.Debug, opts.NoNAT)
			if len(altNotes) > 0 && opts.Debug {
				log.Println("[send] connectivity hints:")
				for _, note := range altNotes {
					log.Printf("  - %s", note)
				}
			}
			relays := relayCandidateList(opts.Relay)
			if len(relays) == 0 {
				if opts.Debug {
					log.Printf("[send] no relay candidates configured; operating without relay fallback")
				}
			}
			if len(relays) > 0 {
				relayAddr = autoSelectRelay(relays)
				if relayAddr != "" {
					if opts.Debug {
						log.Printf("[send] auto-selected relay %s", relayAddr)
					}
				} else if opts.Debug {
					log.Printf("[send] relay candidates unreachable: %v", relays)
				}
			}
			if relayAddr != "" {
				idb := make([]byte, 6)
				_, _ = rand.Read(idb)
				relayID = fmt.Sprintf("%x", idb)
				relayAdvert = fmt.Sprintf("relay://%s/%s", relayAddr, relayID)
				if opts.Debug {
					log.Printf("[send] prepared relay registration %s", relayAdvert)
				}
			}
		}()

		// (b) Syncthing relay pool (parallel with NAT)
		if !opts.NoNAT {
			netWg.Add(1)
			go func() {
				defer netWg.Done()
				stCtx, stCancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer stCancel()
				did, rels, start, serr := stSenderSetup(stCtx, opts.Debug)
				if serr != nil {
					if opts.Debug {
						log.Printf("[st-relay] setup failed (non-fatal): %v", serr)
					}
				} else {
					stDeviceID = did
					stRelays = rels
					stStartAccept = start
					if opts.Debug {
						log.Printf("[st-relay] joined %d relays, device ID: %s", len(rels), did[:16]+"...")
					}
				}
			}()
		}

		netWg.Wait()
		netCh <- netResult{
			ln:            ln,
			primaryAddr:   primaryAddr,
			altAddrs:      altAddrs,
			altNotes:      altNotes,
			release:       release,
			relayAddr:     relayAddr,
			relayAdvert:   relayAdvert,
			relayID:       relayID,
			stDeviceID:    stDeviceID,
			stRelays:      stRelays,
			stStartAccept: stStartAccept,
			firewallWarn:  firewallWarn,
		}
	}()

	// 3) HTTP fallback runs concurrently too: bind the socket and map its port
	// (a second gateway round-trip) while prepare/NAT setup are in flight, and
	// serve as soon as the manifest is known. Any failure just means no links.
	type webResult struct {
		ws    *webServer
		links []webLink
	}
	webCh := make(chan webResult, 1)
	webSrcCh := make(chan prepareResult, 1)
	if !opts.NoWeb {
		if lnWeb, werr := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", opts.WebPort)); werr != nil {
			if opts.Debug {
				log.Printf("[web] listen failed: %v", werr)
			}
		} else {
			go func() {
				wsPort := lnWeb.Addr().(*net.TCPAddr).Port
				// Run the gateway round-trip now, before the source is ready.
				// ensureFirewallRule (net goroutine) may not have landed yet;
				// its netsh rule is per-program, so it covers this port too.
				maps, rel := discoverPortMappings(wsPort, opts.Debug, opts.NoNAT)
				p := <-webSrcCh
				ws, err := buildWebServer(p.srcPath, p.src, p.fm, shortToken, markWebActivity)
				if err != nil {
					if opts.Debug {
						log.Printf("[web] disabled: %v", err)
					}
					lnWeb.Close()
					if rel != nil {
						rel()
					}
					webCh <- webResult{}
					return
				}
				ws.serveOn(lnWeb)
				ws.release = rel
				webCh <- webResult{ws: ws, links: webLinks(wsPort, ws.token, maps)}
			}()
		}
	}

	// Wait for both to finish
	prep := <-prepareCh
	if prep.err != nil {
		log.Fatalf("prepare: %v", prep.err)
	}
	webSrcCh <- prep
	srcPath := prep.srcPath
	dirSrc := prep.src
	fm := prep.fm
	fileHash := prep.dh

	nr := <-netCh
	if nr.err != nil {
		log.Fatalf("%v", nr.err)
	}
	ln := nr.ln
	defer ln.Close()
	if nr.release != nil {
		defer nr.release()
	}

	// Concurrent RANGE server: accept many validated connections and serve requests
	activeConns := 0
	sendPB := newProgressBar("send", fm.Size) // prints nothing until the first Add
	var sentShown int64
	finalizeSendPB := func() {
		if atomic.LoadInt64(&sentShown) > 0 {
			sendPB.Finish()
		}
	}
	markActivity := func(bytes int64) {
		activityMu.Lock()
		lastActivity = time.Now()
		activityMu.Unlock()
		if bytes <= 0 {
			return
		}
		for {
			cur := atomic.LoadInt64(&sentShown)
			if cur >= fm.Size {
				return
			}
			add := bytes
			if cur+add > fm.Size {
				add = fm.Size - cur
			}
			if add <= 0 {
				return
			}
			if atomic.CompareAndSwapInt64(&sentShown, cur, cur+add) {
				sendPB.Add(add)
				return
			}
		}
	}
	onConnStart := func() { activityMu.Lock(); activeConns++; lastActivity = time.Now(); activityMu.Unlock() }
	onConnEnd := func() { activityMu.Lock(); activeConns--; lastActivity = time.Now(); activityMu.Unlock() }

	if spinStop != nil {
		spinStop()
		spinStop = startSpinner("setting up", nil)
	}

	relayAddr := nr.relayAddr
	var relayEnabled bool
	var relayAdvert string
	var relayID string
	if relayAddr != "" {
		relayEnabled = true
		relayAdvert = nr.relayAdvert
		relayID = nr.relayID
	}

	sess := Session{
		Addr:       nr.primaryAddr,
		AltAddrs:   pruneAltAddrs(nr.primaryAddr, nr.altAddrs),
		Relay:      relayAdvert,
		File:       fm,
		Ts:         time.Now().Unix(),
		STDeviceID: nr.stDeviceID,
		STRelays:   nr.stRelays,
	}

	// Nostr signaling: always generate ephemeral keypair for reverse-connect capability
	nostrSK := nostr.GeneratePrivateKey()
	nostrPK, _ := nostr.GetPublicKey(nostrSK)
	sess.NostrPubKey = nostrPK
	if opts.Debug {
		log.Printf("[nostr] generated ephemeral pubkey %s", nostrPK[:16])
	}

	longToken, sessionKey, err := createToken(sess)
	if err != nil {
		log.Fatalf("token create: %v", err)
	}

	if spinStop != nil {
		spinStop()
	}

	fmt.Printf("%s  %s  %s  %s  %s\n", bold("litedrop "+version), dim("|"), cyan("send"), bold(fm.Name), dim(humanBytes(fm.Size)))

	wsStop := func() {}
	webActive := func() int { return 0 }
	var webSrv *webServer // wait loop reads it for the HTTP progress line

	// Start short token publish in background (parallel with long token display)
	type shortResult struct {
		err error
	}
	shortCh := make(chan shortResult, 1)
	if shortToken != "" {
		go func() {
			shortCtx, shortCancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer shortCancel()
			err := nostrPublishShortToken(shortCtx, nostrSK, shortID, shortKey, longToken, opts.Debug)
			shortCh <- shortResult{err}
		}()
	}

	fmt.Println("\n" + cyan("-- receive with litedrop ------------------------------------"))

	shortReady := false
	if shortToken != "" {
		shortSpinStop := startSpinner("preparing short token", nil)
		res := <-shortCh
		if shortSpinStop != nil {
			shortSpinStop()
		}
		shortReady = res.err == nil
		if shortReady {
			fmt.Printf("\n  short code  %s\n    %s\n", dim("(recommended, type or scan)"), green("litedrop -recv "+shortToken))
			if qrText, qrErr := renderTokenQR(shortToken); qrErr == nil {
				fmt.Println("\n  " + dim("QR (short code):"))
				fmt.Print(qr(qrText))
			} else if opts.Debug {
				log.Printf("[send] qr generation failed: %v", qrErr)
			}
		} else {
			fmt.Printf("\n  %s\n", yellow("short code unavailable (Nostr publish failed)"))
			if opts.Debug {
				log.Printf("[nostr] short token unavailable: %v", res.err)
			}
		}
	}
	if !shortReady {
		// Full token is the fallback when the short code could not be published.
		fmt.Printf("\n  %s\n    %s\n", dim("full token  (no Nostr lookup):"), green("litedrop -recv "+longToken))
	}

	// Collect the web fallback and print its links next to the tokens.
	if !opts.NoWeb {
		webSpinStop := startSpinner("web server", nil)
		wr := <-webCh
		if webSpinStop != nil {
			webSpinStop()
		}
		if wr.ws != nil {
			ws := wr.ws
			webSrv = ws
			wsStop = func() { ws.stop() }
			webActive = ws.Active
			defer func() { wsStop() }()
			printWebBlock(ws, wr.links, opts.Debug)
		}
	}
	printStartupWarnings(nr.firewallWarn)
	if opts.Debug && shortReady {
		fmt.Printf("\n  %s\n    %s\n", dim("full token  (no Nostr lookup):"), dim("litedrop -recv "+longToken))
	}
	hint := "Ctrl+C exits"
	if opts.IdleTimeout > 0 {
		hint = "Enter resets idle, Ctrl+C exits"
	}
	fmt.Printf("\n%s  %s\n", magenta("waiting for receiver..."), dim("("+hint+")"))

	if opts.Debug {
		log.Printf("[send] addr=%s alt=%v relay=%s file=%s size=%d sha=%s", sess.Addr, sess.AltAddrs, sess.Relay, fm.Name, fm.Size, fm.SHA256)
	}

	// Nostr: publish addresses + ST relay info in background for reverse-connect support
	go func() {
		allAddrs := append([]string{sess.Addr}, sess.AltAddrs...)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := nostrPublishAddrs(ctx, nostrSK, sessionKey, allAddrs, sess.Relay, sess.STDeviceID, sess.STRelays, opts.Debug); err != nil {
			if opts.Debug {
				log.Printf("[nostr] publish failed: %v", err)
			}
		}
	}()

	// Helper to read and verify a token, skipping an initial relay OK line if present
	readExpected := func(ac acceptedConn, expected string) (string, error) {
		// Allow for a leading relay "OK" line
		for i := 0; i < 2; i++ {
			if err := ac.conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
				return "", err
			}
			line, err := ac.reader.ReadString('\n')
			ac.conn.SetReadDeadline(time.Time{})
			if err != nil {
				return "", err
			}
			received := strings.TrimSpace(line)
			if received == "" {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(received), "OK") {
				// Relay control line, read the next line as token
				continue
			}
			if received != authLine(expected) {
				return "", fmt.Errorf("unexpected token")
			}
			return received, nil
		}
		return "", errors.New("no token after relay OK")
	}
	// Validate a connection in background; on success, start serving RANGE commands.
	// If blocking is true, serveRanges runs synchronously (used for relay re-register loop).
	validateConn := func(ac acceptedConn, expected string, blocking bool) {
		// Try to read the expected token; close on failure
		if _, err := readExpected(ac, expected); err != nil {
			if opts.Debug {
				log.Printf("[send] drop %s: %v", ac.source, err)
			}
			if ac.cancel != nil {
				ac.cancel()
			} else {
				ac.conn.Close()
			}
			return
		}
		if opts.Debug {
			log.Printf("[send] %s provided valid token", ac.source)
		}
		// Upgrade to encrypted connection using session key
		tuneTCP(ac.conn)
		sc, err := newSecureConn(ac.conn, ac.reader, sessionKey, true)
		if err != nil {
			log.Printf("[send] secure conn setup failed for %s: %v", ac.source, err)
			if ac.cancel != nil {
				ac.cancel()
			} else {
				ac.conn.Close()
			}
			return
		}
		secAc := acceptedConn{
			conn:   sc,
			reader: bufio.NewReader(sc),
			source: ac.source,
			cancel: ac.cancel,
		}
		onConnStart()
		serve := func() {
			defer func() {
				if ac.cancel != nil {
					ac.cancel()
				} else {
					ac.conn.Close()
				}
				onConnEnd()
			}()
			serveRanges(secAc, srcPath, fm, dirSrc, fileHash, markActivity, opts.Debug)
		}
		if blocking {
			serve()
		} else {
			go serve()
		}
	}
	// Accept direct connections in a loop and validate tokens concurrently
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tp := fmt.Sprintf("direct %s", c.RemoteAddr())
			reader := bufio.NewReader(c)
			ac := acceptedConn{
				conn:   c,
				reader: reader,
				source: tp,
				cancel: func() { c.Close() },
			}
			go validateConn(ac, longToken, false)
		}
	}()

	// Nostr: subscribe for receiver responses and reverse-connect
	nostrCtx, nostrCancel := context.WithCancel(context.Background())
	defer nostrCancel()
	respCh := nostrSubscribeResponses(nostrCtx, nostrSK, sessionKey, opts.Debug)
	// One dial loop per receiver address: repeated/duplicated Nostr events for
	// the same address must not stack up additional loops.
	var revLoopMu sync.Mutex
	revLoops := map[string]bool{}
	go func() {
		offers := make(map[string]bool)
		for msg := range respCh {
			if msg.ICE != nil {
				if msg.Phase == "ice_offer" && !offers[msg.Author] {
					offers[msg.Author] = true
					startPeer(nostrCtx, nostrSK, msg.Author, sessionKey, msg.ICE, opts.Debug, nil, func(mode string, c net.Conn) {
						validateConn(acceptedConn{conn: c, reader: bufio.NewReader(c), source: mode}, longToken, true)
					})
				}
				continue
			}
			activityMu.Lock()
			lastActivity = time.Now()
			activityMu.Unlock()
			if opts.Debug && msg.Phase != "" {
				log.Printf("[send] control phase from receiver: %s", msg.Phase)
			}
			if msg.Phase == "direct_fail" || msg.Phase == "switch_relay" {
				continue
			}
			// Try each address; for any that work, keep connecting periodically
			for _, addr := range msg.Addrs {
				go func(addr string) {
					revLoopMu.Lock()
					if revLoops[addr] {
						revLoopMu.Unlock()
						return
					}
					revLoops[addr] = true
					revLoopMu.Unlock()
					defer func() {
						revLoopMu.Lock()
						delete(revLoops, addr)
						revLoopMu.Unlock()
					}()
					if opts.Debug {
						log.Printf("[send] nostr: probing %s", addr)
					}
					probe, err := dialTimeoutFallback("tcp", addr, 10*time.Second)
					if err != nil {
						if opts.Debug {
							log.Printf("[send] nostr: probe %s failed: %v", addr, err)
						}
						return
					}
					// Probe succeeded — validate and keep connecting
					ac := acceptedConn{
						conn:   probe,
						reader: bufio.NewReader(probe),
						source: "nostr-reverse " + addr,
						cancel: func() { probe.Close() },
					}
					validateConn(ac, longToken, false)

					// Keep opening connections to this working address.
					// Open a batch of connections quickly, then maintain them.
					for {
						select {
						case <-nostrCtx.Done():
							return
						case <-time.After(500 * time.Millisecond): // reduced from 1s for even faster supply
						}
						// Keep at least one probing connection alive even when no active receivers yet,
						// otherwise receiver can stall waiting for reverse mode handoff.
						activityMu.Lock()
						active := activeConns
						activityMu.Unlock()
						batch := 1
						if active > 0 {
							batch = 6 // matches the receiver's reverse-mode worker count
						}
						// Parallel dial for batch connections
						connCh := make(chan net.Conn, batch)
						errCh := make(chan error, batch)
						for n := 0; n < batch; n++ {
							go func() {
								c, err := dialTimeoutFallback("tcp", addr, 10*time.Second)
								if err != nil {
									errCh <- err
									return
								}
								connCh <- c
							}()
						}
						for n := 0; n < batch; n++ {
							select {
							case c := <-connCh:
								ac := acceptedConn{
									conn:   c,
									reader: bufio.NewReader(c),
									source: "nostr-reverse " + addr,
									cancel: func() { c.Close() },
								}
								validateConn(ac, longToken, false)
							case err := <-errCh:
								if opts.Debug {
									log.Printf("[send] batch dial failed: %v", err)
								}
								return // address no longer reachable, stop
							}
						}
					}
				}(addr)
			}
		}
	}()

	if relayEnabled {
		// Re-register on relay after each connection is served so multiple receivers can use relay
		go func() {
			for {
				rc, err := dialTimeoutFallback("tcp", relayAddr, 10*time.Second)
				if err != nil {
					if opts.Debug {
						log.Printf("[send] relay dial failed: %v", err)
					}
					time.Sleep(5 * time.Second)
					continue
				}
				if _, err := fmt.Fprintf(rc, "REGISTER %s\n", relayID); err != nil {
					if opts.Debug {
						log.Printf("[send] relay register failed: %s", err)
					}
					rc.Close()
					time.Sleep(5 * time.Second)
					continue
				}
				br := bufio.NewReader(rc)
				resp, err := br.ReadString('\n')
				if err != nil {
					if opts.Debug {
						log.Printf("[send] relay register failed: %s", err)
					}
					rc.Close()
					time.Sleep(5 * time.Second)
					continue
				}
				if !strings.HasPrefix(resp, "OK") {
					if opts.Debug {
						log.Printf("[send] relay register failed: %s", strings.TrimSpace(resp))
					}
					rc.Close()
					time.Sleep(5 * time.Second)
					continue
				}
				if opts.Debug {
					log.Printf("[send] relay registered %s waiting for peer", relayAdvert)
				}
				ac := acceptedConn{
					conn:   rc,
					reader: br,
					source: fmt.Sprintf("relay %s", relayAddr),
					cancel: func() { rc.Close() },
				}
				// validateConn with blocking=true; blocks until done via serveRanges
				validateConn(ac, longToken, true)
				// After connection finishes, re-register
			}
		}()
	}

	// Syncthing relay: accept connections in background
	if nr.stStartAccept != nil {
		stCtx, stCancel := context.WithCancel(context.Background())
		defer stCancel()
		stConns := nr.stStartAccept(stCtx)
		go func() {
			for conn := range stConns {
				c := conn
				ac := acceptedConn{
					conn:   c,
					reader: bufio.NewReader(c),
					source: fmt.Sprintf("st-relay %s", c.RemoteAddr()),
					cancel: func() { c.Close() },
				}
				go validateConn(ac, longToken, false)
			}
		}()
	}

	if opts.Debug {
		log.Printf("[send] waiting for receiver connections (range mode). Press Ctrl+C to stop.")
	}

	// Handle Ctrl+C for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	// Idle timeout disabled (default): keep serving until the user presses Ctrl+C.
	// The idle loop below still runs — it is what draws the "http:" download
	// progress line — it just never counts down to an exit.
	if opts.Debug && opts.IdleTimeout <= 0 {
		log.Printf("[send] idle timeout disabled; serving until Ctrl+C")
	}

	// Idle loop: exit after period of inactivity once at least one connection handled
	// Listen for Enter key to reset idle timer
	enterCh := make(chan struct{}, 1)
	go func() {
		r := bufio.NewReader(os.Stdin)
		for {
			_, err := r.ReadString('\n')
			if err != nil {
				// stdin closed/EOF (e.g. running in the background): Enter-based
				// idle reset is unavailable; exit instead of spinning on EOF.
				return
			}
			select {
			case enterCh <- struct{}{}:
			default:
			}
		}
	}()

	hadActivity := false
	var countdownStart time.Time
	showingCountdown := false
	showingWeb := false
	webServed := int64(0) // totals already reported on their own line
	for {
		select {
		case <-sigCh:
			finalizeSendPB()
			if showingCountdown {
				outputMu.Lock()
				fmt.Print(clearLineStr)
				outputMu.Unlock()
			}
			return
		case <-enterCh:
			// Reset idle timer on Enter
			activityMu.Lock()
			lastActivity = time.Now()
			activityMu.Unlock()
			outputMu.Lock()
			if showingCountdown {
				fmt.Printf("\033[A" + clearLineStr)
				showingCountdown = false
			} else {
				fmt.Printf("\033[A" + clearLineStr)
			}
			outputMu.Unlock()
			continue
		case <-time.After(1 * time.Second):
		}
		activityMu.Lock()
		idle := time.Since(lastActivity)
		conns := activeConns
		active := conns
		activityMu.Unlock()
		// A browser/wget download counts as activity too, otherwise -idle would
		// kill the web server in the middle of a large HTTP fetch.
		active += webActive()
		// HTTP progress is printed here, once a second, never from a handler
		// (a console click would stall the write). Hidden while a litedrop
		// connection draws its own progress bar on the same line.
		if webSrv != nil && conns == 0 {
			served, reqs := webSrv.Stats()
			st := webSrv.statusLine(time.Now())
			if st != "" {
				st = "\r" + padRight(st, 80)
				outputMu.Lock()
				fmt.Print(st)
				outputMu.Unlock()
				showingWeb = true
				webServed = served
			} else if showingWeb || (served > 0 && served != webServed) {
				// Download finished (or was fast enough that no live sample was
				// taken): report the totals once, then stay quiet until they change.
				plural := "s"
				if reqs == 1 {
					plural = ""
				}
				outputMu.Lock()
				fmt.Print(clearLineStr)
				fmt.Printf("http: %s sent, %d request%s\n", humanBytes(served), reqs, plural)
				outputMu.Unlock()
				showingWeb = false
				webServed = served
			}
		}
		// Arm the idle countdown only once a receiver has actually connected;
		// lastActivity starts at process startup, so gating on idle alone would
		// start the countdown before anyone had a chance to use the token.
		if active > 0 {
			hadActivity = true
		}
		if idle < 2*time.Second && showingCountdown {
			outputMu.Lock()
			fmt.Print(clearLineStr)
			outputMu.Unlock()
			showingCountdown = false
		}
		if opts.IdleTimeout > 0 && hadActivity && active == 0 && idle > 2*time.Second {
			if !showingCountdown {
				countdownStart = time.Now()
				showingCountdown = true
			}
			remaining := time.Duration(opts.IdleTimeout)*time.Second - time.Since(countdownStart)
			if remaining <= 0 {
				outputMu.Lock()
				fmt.Print(clearLineStr)
				outputMu.Unlock()
				break
			}
			line := padRight(fmt.Sprintf("\ridle: closing in %ds  (Enter resets, Ctrl+C exits)", int(remaining.Seconds())), 80)
			outputMu.Lock()
			fmt.Print(magenta(line))
			outputMu.Unlock()
		} else if showingCountdown && active > 0 {
			outputMu.Lock()
			fmt.Print(clearLineStr)
			outputMu.Unlock()
			showingCountdown = false
		}
	}
	finalizeSendPB()
}
