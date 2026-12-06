package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// Simple in-memory relay server.
// Protocol (very small): client connects and sends a line: "REGISTER <id>\n" to wait
// or "CONNECT <id>\n" to connect to a waiting peer. The relay pairs them and proxies bytes.

func relayCmd(args []string) {
	if len(args) >= 1 && args[0] == "serve" {
		addr := ":9999"
		if len(args) >= 2 {
			addr = args[1]
		}
		log.Printf("starting relay server on %s", addr)
		if err := runRelayServer(addr); err != nil {
			log.Fatalf("relay server: %v", err)
		}
		return
	}
	fmt.Println("usage: mitsync relay serve [addr]")
}

type relayWaiter struct {
	conn   net.Conn
	ready  chan struct{} // closed when a peer connects
	peer   net.Conn
	mu     sync.Mutex
	closed bool
}

const relayWaiterTTL = 5 * time.Minute

func runRelayServer(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	waiters := make(map[string]*relayWaiter)
	mu := sync.Mutex{}

	// Periodic cleanup of stale waiters
	go func() {
		for {
			time.Sleep(30 * time.Second)
			mu.Lock()
			for id, w := range waiters {
				w.mu.Lock()
				if w.closed {
					delete(waiters, id)
				}
				w.mu.Unlock()
			}
			mu.Unlock()
		}
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handleRelayConn(c, waiters, &mu)
	}
}

func handleRelayConn(c net.Conn, waiters map[string]*relayWaiter, mu *sync.Mutex) {
	// Set a deadline for reading the initial command
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	c.SetReadDeadline(time.Time{})
	if err != nil {
		log.Printf("read cmd: %v", err)
		c.Close()
		return
	}
	line = strings.TrimSpace(line)
	// simple ping check
	if strings.EqualFold(line, "PING") {
		io.WriteString(c, "PONG\n")
		c.Close()
		return
	}
	parts := strings.SplitN(line, " ", 2)
	if len(parts) != 2 {
		io.WriteString(c, "ERR invalid\n")
		c.Close()
		return
	}
	cmd := strings.ToUpper(parts[0])
	id := parts[1]
	switch cmd {
	case "REGISTER":
		mu.Lock()
		if existing, ok := waiters[id]; ok {
			// Clean up old waiter with same id
			existing.mu.Lock()
			existing.closed = true
			existing.conn.Close()
			existing.mu.Unlock()
			delete(waiters, id)
		}
		w := &relayWaiter{
			conn:  c,
			ready: make(chan struct{}),
		}
		waiters[id] = w
		mu.Unlock()
		io.WriteString(c, "OK waiting\n")

		// Block until peer connects or connection dies, with TTL
		timer := time.NewTimer(relayWaiterTTL)
		defer timer.Stop()

		// Monitor connection health in background.
		// Use a dedicated "monitor" connection read that stops when
		// w.ready is closed (peer connected), avoiding a concurrent
		// Read on 'c' during proxy().
		disconnected := make(chan struct{})
		monitorDone := make(chan struct{})
		go func() {
			defer close(monitorDone)
			buf := make([]byte, 1)
			c.SetReadDeadline(time.Now().Add(relayWaiterTTL))
			_, err := c.Read(buf)
			// Only signal disconnection if the peer hasn't connected yet.
			// If w.ready is already closed, proxy() will handle this connection.
			select {
			case <-w.ready:
				// Peer already connected; if we read data, push it back
				// via a wrapper (not worth the complexity for 1 byte).
				// The read likely returned an error because we set a deadline
				// or the connection was closed. Either way, proxy handles it.
				_ = err
				return
			default:
				close(disconnected)
			}
		}()

		select {
		case <-w.ready:
			// Peer connected — wait for monitor goroutine to finish,
			// then proxy bytes. The monitor will see w.ready is closed and exit.
			c.SetReadDeadline(time.Now()) // unblock the monitor read
			<-monitorDone
			c.SetReadDeadline(time.Time{}) // clear deadline for proxy
			if w.peer != nil {
				proxy(pairConn{a: c, b: w.peer})
			}
		case <-disconnected:
			// Client disconnected while waiting
			w.mu.Lock()
			w.closed = true
			w.mu.Unlock()
			mu.Lock()
			if cur, ok := waiters[id]; ok && cur == w {
				delete(waiters, id)
			}
			mu.Unlock()
			c.Close()
		case <-timer.C:
			// TTL expired
			w.mu.Lock()
			w.closed = true
			w.mu.Unlock()
			mu.Lock()
			if cur, ok := waiters[id]; ok && cur == w {
				delete(waiters, id)
			}
			mu.Unlock()
			c.Close()
		}

	case "CONNECT":
		mu.Lock()
		w, ok := waiters[id]
		if !ok {
			mu.Unlock()
			io.WriteString(c, "ERR notfound\n")
			c.Close()
			return
		}
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			delete(waiters, id)
			mu.Unlock()
			io.WriteString(c, "ERR notfound\n")
			c.Close()
			return
		}
		delete(waiters, id)
		w.peer = c
		w.mu.Unlock()
		mu.Unlock()
		io.WriteString(c, "OK paired\n")
		io.WriteString(w.conn, "OK paired\n")
		// Signal the waiting goroutine; proxy happens there
		close(w.ready)

	default:
		io.WriteString(c, "ERR unknown\n")
		c.Close()
		return
	}
}

type pairConn struct {
	a net.Conn
	b net.Conn
}

func proxy(p pairConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(p.a, p.b)
		p.a.Close()
	}()
	go func() {
		defer wg.Done()
		io.Copy(p.b, p.a)
		p.b.Close()
	}()
	wg.Wait()
}
