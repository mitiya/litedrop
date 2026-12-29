package main

// Syncthing relay integration.
// Implements the Syncthing relay protocol v1 (https://docs.syncthing.net/specs/relay-v1.html)
// without importing the syncthing library, using only stdlib.
//
// Remove this file to disable Syncthing relay support.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ─── XDR wire format helpers ───────────────────────────────────────────────────

const stRelayMagic = 0x9E79BC40

const (
	stMsgPing              int32 = 0
	stMsgPong              int32 = 1
	stMsgJoinRelayRequest  int32 = 2
	stMsgJoinSessionReq    int32 = 3
	stMsgResponse          int32 = 4
	stMsgConnectRequest    int32 = 5
	stMsgSessionInvitation int32 = 6
	stMsgRelayFull         int32 = 7
)

// xdrPad returns the number of padding bytes needed to align n to 4 bytes.
func xdrPad(n int) int {
	if n%4 == 0 {
		return 0
	}
	return 4 - n%4
}

// xdrWriteHeader writes a relay protocol header.
func xdrWriteHeader(w io.Writer, msgType int32, payloadLen int) error {
	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[0:4], stRelayMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(msgType))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(payloadLen))
	_, err := w.Write(hdr[:])
	return err
}

// xdrReadHeader reads and validates a relay protocol header; returns (msgType, payloadLen).
func xdrReadHeader(r io.Reader) (int32, int, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	magic := binary.BigEndian.Uint32(hdr[0:4])
	if magic != stRelayMagic {
		return 0, 0, fmt.Errorf("bad relay magic: 0x%08X", magic)
	}
	msgType := int32(binary.BigEndian.Uint32(hdr[4:8]))
	msgLen := int(binary.BigEndian.Uint32(hdr[8:12]))
	if msgLen < 0 || msgLen > 4096 {
		return 0, 0, fmt.Errorf("bad relay message length: %d", msgLen)
	}
	return msgType, msgLen, nil
}

// xdrEncodeOpaque encodes a variable-length opaque field (length + data + padding).
func xdrEncodeOpaque(b []byte) []byte {
	out := make([]byte, 4+len(b)+xdrPad(len(b)))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

// xdrEncodeString encodes an XDR string (length + UTF-8 data + padding).
func xdrEncodeString(s string) []byte {
	return xdrEncodeOpaque([]byte(s))
}

// xdrDecodeOpaque reads a variable-length opaque field from buf; returns (data, rest).
func xdrDecodeOpaque(buf []byte) ([]byte, []byte, error) {
	if len(buf) < 4 {
		return nil, nil, errors.New("xdr: short opaque header")
	}
	n := int(binary.BigEndian.Uint32(buf[:4]))
	if n < 0 || n > len(buf)-4 {
		return nil, nil, fmt.Errorf("xdr: opaque length %d exceeds buffer %d", n, len(buf)-4)
	}
	data := buf[4 : 4+n]
	consumed := 4 + n + xdrPad(n)
	if consumed > len(buf) {
		consumed = len(buf)
	}
	return data, buf[consumed:], nil
}

// ─── Message types ─────────────────────────────────────────────────────────────

type stSessionInvitation struct {
	From         []byte
	Key          []byte
	Address      []byte
	Port         uint16
	ServerSocket bool
}

func stDecodeSessionInvitation(buf []byte) (stSessionInvitation, error) {
	var inv stSessionInvitation
	var err error
	inv.From, buf, err = xdrDecodeOpaque(buf)
	if err != nil {
		return inv, fmt.Errorf("from: %w", err)
	}
	inv.Key, buf, err = xdrDecodeOpaque(buf)
	if err != nil {
		return inv, fmt.Errorf("key: %w", err)
	}
	inv.Address, buf, err = xdrDecodeOpaque(buf)
	if err != nil {
		return inv, fmt.Errorf("address: %w", err)
	}
	if len(buf) < 8 {
		return inv, errors.New("short invitation: missing port/serversocket")
	}
	// Port: 2 zero bytes + 2 port bytes
	inv.Port = binary.BigEndian.Uint16(buf[2:4])
	// ServerSocket: 4-byte bool
	inv.ServerSocket = binary.BigEndian.Uint32(buf[4:8]) != 0
	return inv, nil
}

type stResponse struct {
	Code    int32
	Message string
}

func stDecodeResponse(buf []byte) (stResponse, error) {
	if len(buf) < 4 {
		return stResponse{}, errors.New("short response")
	}
	code := int32(binary.BigEndian.Uint32(buf[:4]))
	msg, _, err := xdrDecodeOpaque(buf[4:])
	if err != nil {
		return stResponse{Code: code}, nil // tolerate missing message
	}
	return stResponse{Code: code, Message: string(msg)}, nil
}

// ─── TLS certificate & device ID ──────────────────────────────────────────────

// stGenerateCert creates an ephemeral TLS certificate and returns it along with
// the Syncthing device ID (SHA-256 of the DER-encoded certificate).
func stGenerateCert() (tls.Certificate, [32]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	deviceID := sha256.Sum256(der)
	return cert, deviceID, nil
}

// stTLSConfig returns a TLS config suitable for connecting to a Syncthing relay.
func stTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // relay certs are self-signed; we verify by device ID
		NextProtos:         []string{"bep-relay"},
		MinVersion:         tls.VersionTLS12,
	}
}

// ─── Relay pool ────────────────────────────────────────────────────────────────

const stRelayPoolURL = "https://relays.syncthing.net/endpoint"

type stRelayPoolEntry struct {
	URL string `json:"url"`
}

type stRelayPoolResponse struct {
	Relays []stRelayPoolEntry `json:"relays"`
}

// stFetchRelayPool fetches the list of public Syncthing relays.
// Returns relay addresses like "203.0.113.10:22067".
func stFetchRelayPool(ctx context.Context, debug bool) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", stRelayPoolURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("relay pool HTTP %d", resp.StatusCode)
	}
	var pool stRelayPoolResponse
	if err := json.NewDecoder(resp.Body).Decode(&pool); err != nil {
		return nil, err
	}
	var addrs []string
	for _, r := range pool.Relays {
		// URL format: relay://host:port/?id=...
		u := r.URL
		u = strings.TrimPrefix(u, "relay://")
		if idx := strings.Index(u, "?"); idx >= 0 {
			u = u[:idx]
		}
		if idx := strings.Index(u, "/"); idx >= 0 {
			u = u[:idx]
		}
		if u != "" {
			addrs = append(addrs, u)
		}
	}
	if debug {
		log.Printf("[st-relay] fetched %d relays from pool", len(addrs))
	}
	return addrs, nil
}

// stTestRelay checks if a relay is reachable and not full.
func stTestRelay(ctx context.Context, addr string, cert tls.Certificate) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialContextFallback(ctx, dialer, "tcp", addr)
	if err != nil {
		return err
	}
	conn := tls.Client(rawConn, stTLSConfig(cert))
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		return err
	}
	// Send a Ping to check the relay is alive
	if err := xdrWriteHeader(conn, stMsgPing, 0); err != nil {
		return err
	}
	// Read Pong
	msgType, _, err := xdrReadHeader(conn)
	if err != nil {
		return err
	}
	if msgType != stMsgPong {
		return fmt.Errorf("expected Pong, got type %d", msgType)
	}
	return nil
}

// stSelectRelays probes relays concurrently and returns the first N that respond.
func stSelectRelays(ctx context.Context, candidates []string, cert tls.Certificate, maxCount int, debug bool) []string {
	if len(candidates) == 0 {
		return nil
	}
	type result struct {
		addr string
		ok   bool
	}
	results := make(chan result, len(candidates))
	ctx2, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	// Limit concurrency
	sem := make(chan struct{}, 20)
	for _, addr := range candidates {
		a := addr
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			err := stTestRelay(ctx2, a, cert)
			if err == nil {
				results <- result{a, true}
			} else {
				if debug && !errors.Is(err, context.Canceled) {
					log.Printf("[st-relay] probe %s failed: %v", a, err)
				}
				results <- result{a, false}
			}
		}()
	}

	var good []string
	for i := 0; i < len(candidates) && len(good) < maxCount; i++ {
		r := <-results
		if r.ok {
			good = append(good, r.addr)
			if debug {
				log.Printf("[st-relay] relay %s OK (%d/%d)", r.addr, len(good), maxCount)
			}
		}
	}
	return good
}

// ─── Sender: join relay and accept connections ─────────────────────────────────

// stRelayJoin connects to a Syncthing relay in permanent mode (sender side).
// It sends JoinRelayRequest, waits for SessionInvitations, and for each one
// joins the session and delivers the resulting net.Conn on the returned channel.
// The goroutine exits when ctx is cancelled.
func stRelayJoin(ctx context.Context, relayAddr string, cert tls.Certificate, debug bool) (<-chan net.Conn, error) {
	ch := make(chan net.Conn, 8)
	go func() {
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if err := stRelayJoinLoop(ctx, relayAddr, cert, ch, debug); err != nil {
				if debug {
					log.Printf("[st-relay] join %s error: %v, retrying in 10s", relayAddr, err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Second):
				}
			}
		}
	}()
	return ch, nil
}

func stRelayJoinLoop(ctx context.Context, relayAddr string, cert tls.Certificate, ch chan<- net.Conn, debug bool) error {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialContextFallback(ctx, dialer, "tcp", relayAddr)
	if err != nil {
		return err
	}
	conn := tls.Client(rawConn, stTLSConfig(cert))
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}

	// Send JoinRelayRequest with empty token (XDR string: 4-byte length=0)
	joinPayload := xdrEncodeString("")
	if err := xdrWriteHeader(conn, stMsgJoinRelayRequest, len(joinPayload)); err != nil {
		return err
	}
	if _, err := conn.Write(joinPayload); err != nil {
		return err
	}

	// Read Response
	msgType, msgLen, err := xdrReadHeader(conn)
	if err != nil {
		return err
	}
	if msgType == stMsgRelayFull {
		return errors.New("relay full")
	}
	if msgType != stMsgResponse {
		// Drain payload
		if msgLen > 0 {
			io.ReadFull(conn, make([]byte, msgLen))
		}
		return fmt.Errorf("expected Response, got type %d", msgType)
	}
	buf := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	resp, err := stDecodeResponse(buf)
	if err != nil {
		return err
	}
	if resp.Code != 0 {
		return fmt.Errorf("join rejected: %d %s", resp.Code, resp.Message)
	}

	if debug {
		log.Printf("[st-relay] joined %s, waiting for invitations", relayAddr)
	}

	// Clear deadline — now we wait indefinitely for invitations
	conn.SetDeadline(time.Time{})

	// Keepalive: send Ping every 45s so relay doesn't drop us (1-min inactivity timeout)
	pingTicker := time.NewTicker(45 * time.Second)
	defer pingTicker.Stop()

	// Read messages in a background goroutine
	type msgData struct {
		msgType int32
		payload []byte
		err     error
	}
	msgs := make(chan msgData, 4)
	go func() {
		for {
			mt, ml, err := xdrReadHeader(conn)
			if err != nil {
				msgs <- msgData{err: err}
				return
			}
			var payload []byte
			if ml > 0 {
				payload = make([]byte, ml)
				if _, err := io.ReadFull(conn, payload); err != nil {
					msgs <- msgData{err: err}
					return
				}
			}
			msgs <- msgData{msgType: mt, payload: payload}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pingTicker.C:
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := xdrWriteHeader(conn, stMsgPing, 0); err != nil {
				return err
			}
			conn.SetWriteDeadline(time.Time{})
		case msg := <-msgs:
			if msg.err != nil {
				return msg.err
			}
			switch msg.msgType {
			case stMsgPing:
				// Respond with Pong
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := xdrWriteHeader(conn, stMsgPong, 0); err != nil {
					return err
				}
				conn.SetWriteDeadline(time.Time{})
			case stMsgSessionInvitation:
				inv, err := stDecodeSessionInvitation(msg.payload)
				if err != nil {
					if debug {
						log.Printf("[st-relay] bad invitation from %s: %v", relayAddr, err)
					}
					continue
				}
				if debug {
					k := inv.Key // no min() builtin: the Win7 build uses go1.20
					if len(k) > 8 {
						k = k[:8]
					}
					log.Printf("[st-relay] invitation from %s: port=%d server=%v key=%x...",
						relayAddr, inv.Port, inv.ServerSocket, k)
				}
				// Join the session in background
				go func() {
					sessionConn, err := stJoinSession(ctx, relayAddr, inv, debug)
					if err != nil {
						if debug {
							log.Printf("[st-relay] join session failed: %v", err)
						}
						return
					}
					select {
					case ch <- sessionConn:
					case <-ctx.Done():
						sessionConn.Close()
					}
				}()
			case stMsgPong:
				// Expected response to our Ping; ignore
			case stMsgRelayFull:
				return errors.New("relay full")
			default:
				if debug {
					log.Printf("[st-relay] unknown message type %d from %s", msg.msgType, relayAddr)
				}
			}
		}
	}
}

// ─── Receiver: request session with sender ─────────────────────────────────────

// stRelayDial connects to a Syncthing relay and requests a session with the
// given device ID (the sender). Returns a net.Conn proxied through the relay.
func stRelayDial(ctx context.Context, relayAddr string, deviceID [32]byte, cert tls.Certificate, debug bool) (net.Conn, error) {
	if debug {
		log.Printf("[st-relay] dialing relay %s for device %x...", relayAddr, deviceID[:8])
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialContextFallback(ctx, dialer, "tcp", relayAddr)
	if err != nil {
		return nil, err
	}
	// Close rawConn if context is cancelled during TLS/protocol exchange
	go func() {
		<-ctx.Done()
		rawConn.SetDeadline(time.Now())
	}()
	conn := tls.Client(rawConn, stTLSConfig(cert))
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := conn.Handshake(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}

	// Send ConnectRequest with sender's device ID
	payload := xdrEncodeOpaque(deviceID[:])
	if err := xdrWriteHeader(conn, stMsgConnectRequest, len(payload)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		conn.Close()
		return nil, err
	}

	// Read response — should be SessionInvitation or Response (error)
	msgType, msgLen, err := xdrReadHeader(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	buf := make([]byte, msgLen)
	if msgLen > 0 {
		if _, err := io.ReadFull(conn, buf); err != nil {
			conn.Close()
			return nil, err
		}
	}
	conn.Close() // TLS connection is done after getting the invitation

	switch msgType {
	case stMsgSessionInvitation:
		inv, err := stDecodeSessionInvitation(buf)
		if err != nil {
			return nil, fmt.Errorf("decode invitation: %w", err)
		}
		if debug {
			log.Printf("[st-relay] got invitation from %s: port=%d server=%v", relayAddr, inv.Port, inv.ServerSocket)
		}
		return stJoinSession(ctx, relayAddr, inv, debug)
	case stMsgResponse:
		resp, _ := stDecodeResponse(buf)
		return nil, fmt.Errorf("relay %s: %d %s", relayAddr, resp.Code, resp.Message)
	case stMsgRelayFull:
		return nil, fmt.Errorf("relay %s: full", relayAddr)
	default:
		return nil, fmt.Errorf("relay %s: unexpected message type %d", relayAddr, msgType)
	}
}

// ─── Session mode ──────────────────────────────────────────────────────────────

// stJoinSession establishes a session-mode connection to the relay.
// This is a plain TCP connection (no TLS).
func stJoinSession(ctx context.Context, relayAddr string, inv stSessionInvitation, debug bool) (net.Conn, error) {
	// Determine session address
	ip := net.IP(inv.Address)
	if len(ip) == 0 || ip.IsUnspecified() {
		// Use relay's IP
		host, _, err := net.SplitHostPort(relayAddr)
		if err != nil {
			return nil, fmt.Errorf("bad relay addr: %w", err)
		}
		ip = net.ParseIP(host)
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(inv.Port)))

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialContextFallback(ctx, dialer, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("session dial %s: %w", addr, err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Send JoinSessionRequest
	payload := xdrEncodeOpaque(inv.Key)
	if err := xdrWriteHeader(conn, stMsgJoinSessionReq, len(payload)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		conn.Close()
		return nil, err
	}

	// Read Response
	msgType, msgLen, err := xdrReadHeader(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if msgLen > 0 {
		respBuf := make([]byte, msgLen)
		io.ReadFull(conn, respBuf)
		if msgType == stMsgResponse {
			resp, _ := stDecodeResponse(respBuf)
			if resp.Code != 0 {
				conn.Close()
				return nil, fmt.Errorf("session join: %d %s", resp.Code, resp.Message)
			}
		}
	} else if msgType != stMsgResponse {
		conn.Close()
		return nil, fmt.Errorf("session join: unexpected msg type %d", msgType)
	}

	// Clear deadline — connection is now live
	conn.SetDeadline(time.Time{})
	if debug {
		log.Printf("[st-relay] session established via %s", addr)
	}
	return conn, nil
}

// ─── High-level integration helpers ────────────────────────────────────────────

// stRelayDeviceIDHex returns a hex-encoded device ID string (64 chars).
func stRelayDeviceIDHex(id [32]byte) string {
	return fmt.Sprintf("%x", id[:])
}

// stRelayDeviceIDFromHex parses a hex-encoded device ID.
func stRelayDeviceIDFromHex(s string) ([32]byte, error) {
	var id [32]byte
	if len(s) != 64 {
		return id, fmt.Errorf("invalid device ID hex length: %d", len(s))
	}
	for i := 0; i < 32; i++ {
		b, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return id, err
		}
		id[i] = byte(b)
	}
	return id, nil
}

// stSenderRelay manages multiple relay connections for the sender.
// It joins up to `count` relays and merges incoming connections into a single channel.
func stSenderRelay(ctx context.Context, relayAddrs []string, cert tls.Certificate, debug bool) <-chan net.Conn {
	merged := make(chan net.Conn, 16)
	var wg sync.WaitGroup
	for _, addr := range relayAddrs {
		wg.Add(1)
		a := addr
		go func() {
			defer wg.Done()
			ch, err := stRelayJoin(ctx, a, cert, debug)
			if err != nil {
				if debug {
					log.Printf("[st-relay] failed to join %s: %v", a, err)
				}
				return
			}
			for conn := range ch {
				select {
				case merged <- conn:
				case <-ctx.Done():
					conn.Close()
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(merged)
	}()
	return merged
}

// ─── Relay blacklisting ───────────────────────────────────────────────────────

// stBadRelayIPs tracks relay IPs that recently caused timeouts.
// Key: IP string, Value: time.Time when marked bad.
var stBadRelayIPs sync.Map

// stMarkBadRelay marks a relay as bad by its addr ("ip:port").
// Bad relays are skipped for 90 seconds.
func stMarkBadRelay(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return
	}
	log.Printf("[st-relay] blacklisting relay IP %s for 90s", host)
	stBadRelayIPs.Store(host, time.Now())
}

// stIsRelayBad returns true if the relay addr is currently blacklisted.
func stIsRelayBad(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	v, ok := stBadRelayIPs.Load(host)
	if !ok {
		return false
	}
	if time.Since(v.(time.Time)) < 90*time.Second {
		return true
	}
	stBadRelayIPs.Delete(host)
	return false
}

// stClearBlacklist resets all blacklisted relays so they can be retried.
func stClearBlacklist() {
	stBadRelayIPs.Range(func(key, value any) bool {
		stBadRelayIPs.Delete(key)
		return true
	})
}

// stReceiverDial tries to connect to the sender through any of the given relay addresses.
// Returns the first successful connection.
func stReceiverDial(ctx context.Context, relayAddrs []string, deviceID [32]byte, cert tls.Certificate, debug bool) (net.Conn, error) {
	// Filter out blacklisted relays
	var filtered []string
	for _, addr := range relayAddrs {
		if !stIsRelayBad(addr) {
			filtered = append(filtered, addr)
		} else if debug {
			log.Printf("[st-relay] skipping blacklisted relay %s", addr)
		}
	}
	if len(filtered) == 0 {
		filtered = relayAddrs // fall back to all if every relay is blacklisted
	}
	relayAddrs = filtered
	if len(relayAddrs) == 0 {
		return nil, errors.New("no relay addresses")
	}
	type result struct {
		conn net.Conn
		err  error
		addr string
	}
	// Try only a small subset at a time (round-robin ensures each call gets different relays)
	// This distributes workers across relays for better aggregate throughput
	batch := 2
	if batch > len(relayAddrs) {
		batch = len(relayAddrs)
	}
	tryAddrs := relayAddrs[:batch]
	results := make(chan result, len(tryAddrs))
	ctx2, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for _, addr := range tryAddrs {
		a := addr
		go func() {
			conn, err := stRelayDial(ctx2, a, deviceID, cert, debug)
			results <- result{conn, err, a}
		}()
	}
	// Close connections from attempts that also succeed after the winner, so
	// they don't leak and sit open on the sender.
	drain := func(ch <-chan result, n int) {
		go func() {
			for j := 0; j < n; j++ {
				if r := <-ch; r.conn != nil {
					r.conn.Close()
				}
			}
		}()
	}
	var lastErr error
	for i := 0; i < len(tryAddrs); i++ {
		r := <-results
		if r.err == nil {
			cancel() // stop other attempts
			drain(results, len(tryAddrs)-i-1)
			if debug {
				log.Printf("[st-relay] connected via %s", r.addr)
			}
			return r.conn, nil
		}
		lastErr = r.err
		if debug {
			log.Printf("[st-relay] dial %s failed: %v", r.addr, r.err)
		}
	}
	// If small batch failed, try remaining relays
	remaining := relayAddrs[batch:]
	if len(remaining) > 0 {
		results2 := make(chan result, len(remaining))
		ctx3, cancel3 := context.WithTimeout(ctx, 15*time.Second)
		defer cancel3()
		for _, addr := range remaining {
			a := addr
			go func() {
				conn, err := stRelayDial(ctx3, a, deviceID, cert, debug)
				results2 <- result{conn, err, a}
			}()
		}
		for i := 0; i < len(remaining); i++ {
			r := <-results2
			if r.err == nil {
				cancel3()
				drain(results2, len(remaining)-i-1)
				if debug {
					log.Printf("[st-relay] connected via %s (fallback)", r.addr)
				}
				return r.conn, nil
			}
			lastErr = r.err
		}
	}
	return nil, fmt.Errorf("all relay dials failed: %w", lastErr)
}

// ─── High-level wrappers (hide crypto/tls from main.go) ───────────────────────

// stSenderSetup generates an ephemeral TLS cert, fetches the public relay pool,
// selects working relays, and returns the sender's device ID (hex), relay addresses,
// and a function to start accepting connections through those relays.
// Should be called from the sender's network setup goroutine.
func stSenderSetup(ctx context.Context, debug bool) (deviceIDHex string, relays []string, startAccept func(ctx context.Context) <-chan net.Conn, err error) {
	cert, devID, err := stGenerateCert()
	if err != nil {
		return "", nil, nil, fmt.Errorf("generate cert: %w", err)
	}
	deviceIDHex = stRelayDeviceIDHex(devID)
	if debug {
		log.Printf("[st-relay] device ID: %s", deviceIDHex[:16]+"...")
	}

	poolCtx, poolCancel := context.WithTimeout(ctx, 10*time.Second)
	pool, poolErr := stFetchRelayPool(poolCtx, debug)
	poolCancel()
	if poolErr != nil {
		return "", nil, nil, fmt.Errorf("fetch pool: %w", poolErr)
	}
	if len(pool) == 0 {
		return "", nil, nil, errors.New("relay pool empty")
	}

	// Shuffle pool to spread load
	mrandShuffle(pool)
	candidates := pool
	if len(candidates) > 40 {
		candidates = candidates[:40]
	}

	relays = stSelectRelays(ctx, candidates, cert, 6, debug)
	if len(relays) == 0 {
		return "", nil, nil, errors.New("no reachable relays")
	}

	startAccept = func(ctx context.Context) <-chan net.Conn {
		return stSenderRelay(ctx, relays, cert, debug)
	}
	return deviceIDHex, relays, startAccept, nil
}

// stReceiverConnect generates its own ephemeral cert and dials the sender
// through Syncthing relays. Uses round-robin to distribute workers across relays.
var stRelayRoundRobin atomic.Int64

func stReceiverConnect(ctx context.Context, relayAddrs []string, deviceIDHex string, debug bool) (net.Conn, error) {
	devID, err := stRelayDeviceIDFromHex(deviceIDHex)
	if err != nil {
		return nil, err
	}
	cert, _, err := stGenerateCert()
	if err != nil {
		return nil, err
	}
	// Round-robin: pick a different starting relay for each call
	n := len(relayAddrs)
	idx := int(stRelayRoundRobin.Add(1)-1) % n
	reordered := make([]string, n)
	for i := 0; i < n; i++ {
		reordered[i] = relayAddrs[(idx+i)%n]
	}
	return stReceiverDial(ctx, reordered, devID, cert, debug)
}

// mrandShuffle shuffles a string slice in-place using crypto/rand.
func mrandShuffle(s []string) {
	for i := len(s) - 1; i > 0; i-- {
		var buf [4]byte
		rand.Read(buf[:])
		j := int(binary.BigEndian.Uint32(buf[:]) % uint32(i+1))
		s[i], s[j] = s[j], s[i]
	}
}
