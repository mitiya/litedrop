package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHashFileConcurrent checks that hashFileConcurrent's out-of-order stripe
// reads get merged back into hash.Write calls in the correct sequential order,
// by comparing against a plain sha256.Sum256 of the same bytes. Uses odd
// stripe/worker sizes so stripes don't evenly divide the data and completion
// order is genuinely scrambled across workers.
func TestHashFileConcurrent(t *testing.T) {
	sizes := []int{0, 1, 36, 37, 38, 1000, 4096}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			data := make([]byte, size)
			if _, err := rand.Read(data); err != nil {
				t.Fatal(err)
			}
			f, err := os.CreateTemp(t.TempDir(), "hashtest")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.Write(data); err != nil {
				t.Fatal(err)
			}

			got, err := hashFileConcurrent(f, int64(size), 37, 5)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("%x", sha256.Sum256(data))
			if got != want {
				t.Fatalf("hashFileConcurrent = %s, want %s", got, want)
			}
		})
	}
}

// TestHashFileConcurrentShortFile checks that a file shorter than the claimed
// size produces an error instead of silently hashing a zero-padded tail.
func TestHashFileConcurrentShortFile(t *testing.T) {
	data := make([]byte, 100)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(t.TempDir(), "hashtest")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err := hashFileConcurrent(f, 150, 37, 5); err == nil {
		t.Fatal("expected error for file shorter than claimed size, got nil")
	}
}

// TestServeRangesHash checks the HASH command: the reply must block until the
// deferred background hash resolves, then return the real sum.
func TestServeRangesHash(t *testing.T) {
	data := []byte("hello litedrop deferred hash")
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x", sha256.Sum256(data))

	dh := newDeferredHash()
	go func() {
		time.Sleep(50 * time.Millisecond) // resolve after the request arrives
		dh.resolve(want, nil)
	}()

	client, server := net.Pipe()
	defer client.Close()
	fm := FileMeta{Name: "f", Size: int64(len(data)), SHA256: pendingSHAHex}
	go serveRanges(acceptedConn{conn: server, reader: bufio.NewReader(server)}, path, fm, nil, dh, func(int64) {}, false)

	if _, err := io.WriteString(client, "HASH\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(line); got != "HASH "+want {
		t.Fatalf("got %q, want %q", got, "HASH "+want)
	}
	_, _ = io.WriteString(client, "DONE\n")
}

// A frozen console (Windows QuickEdit selection) blocks the goroutine that
// prints the progress line. Transfer workers call Add, so Add must never wait
// on console output — that used to stall whole transfers on both ends.
func TestProgressAddNeverBlocksOnConsole(t *testing.T) {
	outputMu.Lock() // simulate the frozen console: printing blocks
	pb := newProgressBar("t", 100)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			pb.Add(1)
			time.Sleep(10 * time.Millisecond) // span several printer ticks
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		outputMu.Unlock()
		t.Fatal("Add blocked on console output")
	}
	outputMu.Unlock()
	pb.Stop()
	if got := atomic.LoadInt64(&pb.done); got != 100 {
		t.Fatalf("done = %d, want 100", got)
	}
}
