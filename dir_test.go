package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// buildTestTree creates a small directory tree with odd sizes (empty file,
// empty dir, nested files) and returns the expected virtual concatenation.
func buildTestTree(t *testing.T) (string, []byte) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "src")
	files := []struct {
		path string
		size int
	}{
		{"a.bin", 100},
		{"empty.bin", 0},
		{"sub/b.bin", 3000},
		{"sub/deep/c.bin", 7},
	}
	if err := os.MkdirAll(filepath.Join(root, "emptydir"), 0755); err != nil {
		t.Fatal(err)
	}
	var concat []byte
	for i, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte{byte(i + 1)}, f.size)
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatal(err)
		}
		concat = append(concat, data...)
	}
	return root, concat
}

// TestDirSourceRoundTrip checks manifest build/encode/decode, that dirSource
// reads the exact virtual concatenation (including reads spanning file
// boundaries), and that hashFileConcurrent over it matches plain sha256.
func TestDirSourceRoundTrip(t *testing.T) {
	root, concat := buildTestTree(t)

	man, total, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(concat)) {
		t.Fatalf("total = %d, want %d", total, len(concat))
	}

	gz, err := encodeManifest(man)
	if err != nil {
		t.Fatal(err)
	}
	man2, err := decodeManifest(gz)
	if err != nil {
		t.Fatal(err)
	}
	if manifestSHA(man2) != manifestSHA(man) {
		t.Fatal("manifest changed across encode/decode")
	}

	src := newDirSource(root, man)
	defer src.Close()
	got := make([]byte, len(concat))
	// odd read size to force boundary-spanning reads
	for off := 0; off < len(concat); {
		n := 61
		if off+n > len(concat) {
			n = len(concat) - off
		}
		rn, err := src.ReadAt(got[off:off+n], int64(off))
		if err != nil || rn != n {
			t.Fatalf("ReadAt off=%d: n=%d err=%v", off, rn, err)
		}
		off += n
	}
	if !bytes.Equal(got, concat) {
		t.Fatal("dirSource read differs from expected concatenation")
	}

	sum, err := hashFileConcurrent(src, total, 37, 5)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(concat)); sum != want {
		t.Fatalf("hash over dirSource = %s, want %s", sum, want)
	}
}

// TestDirWriterRebuild checks that createDirLayout + dirWriter reproduce the
// source tree from the virtual concatenation, then verifies via dirSource.
func TestDirWriterRebuild(t *testing.T) {
	root, concat := buildTestTree(t)
	man, total, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "dest")
	if _, err := createDirLayout(dest, man); err != nil {
		t.Fatal(err)
	}
	w := newDirWriter(dest, man)
	// odd write size to force boundary-spanning writes
	for off := 0; off < len(concat); {
		n := 53
		if off+n > len(concat) {
			n = len(concat) - off
		}
		if _, err := w.WriteAt(concat[off:off+n], int64(off)); err != nil {
			t.Fatalf("WriteAt off=%d: %v", off, err)
		}
		off += n
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	vs := newDirSource(dest, man)
	defer vs.Close()
	sum, err := hashFileConcurrent(vs, total, 64, 3)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(concat)); sum != want {
		t.Fatalf("rebuilt tree hash = %s, want %s", sum, want)
	}
	// empty dir and empty file must exist too
	if fi, err := os.Stat(filepath.Join(dest, "emptydir")); err != nil || !fi.IsDir() {
		t.Fatalf("emptydir missing: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "empty.bin")); err != nil || fi.Size() != 0 {
		t.Fatalf("empty.bin missing or non-empty: %v", err)
	}
}

// TestPreCovered checks that createDirLayout reports pre-existing sizes and
// preCovered marks exactly the chunks fully backed by them. Virtual layout
// (sizes from buildTestTree): a=[0,100) b=[100,3100) c=[3100,3107).
func TestPreCovered(t *testing.T) {
	root, _ := buildTestTree(t)
	man, total, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "dest")
	// a.bin complete, sub/b.bin short (2000 of 3000), c.bin missing.
	write := func(rel string, n int) {
		p := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, n), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.bin", 100)
	write("sub/b.bin", 2000)
	pre, err := createDirLayout(dest, man)
	if err != nil {
		t.Fatal(err)
	}
	const cs = 500
	n := int((total + cs - 1) / cs) // 7 chunks: [0,500) ... [3000,3107)
	got := preCovered(man, pre, cs, n)
	// pre-existing bytes: [0,2100); chunk 4 = [2000,2500) crosses the gap.
	want := []bool{true, true, true, true, false, false, false}
	for k := range want {
		if got[k] != want[k] {
			t.Fatalf("preCovered = %v, want %v", got, want)
		}
	}
	// A second layout pass sees every file at full size.
	pre, err = createDirLayout(dest, man)
	if err != nil {
		t.Fatal(err)
	}
	for k, c := range preCovered(man, pre, cs, n) {
		if !c {
			t.Fatalf("after layout chunk %d not covered", k)
		}
	}
}

func TestSanitizeRelPath(t *testing.T) {
	for _, bad := range []string{"", "..", "../x", "a/../b", "/abs", "a\\b", "c:stream", "C:/x", "a//b", "./a"} {
		if err := sanitizeRelPath(bad); err == nil {
			t.Errorf("sanitizeRelPath(%q) = nil, want error", bad)
		}
	}
	for _, ok := range []string{"a", "a/b", "a.b/c d/e_f"} {
		if err := sanitizeRelPath(ok); err != nil {
			t.Errorf("sanitizeRelPath(%q) = %v, want nil", ok, err)
		}
	}
}
