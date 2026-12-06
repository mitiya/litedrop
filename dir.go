package main

// Raw directory transfer: instead of packing a directory into a tar.gz (which
// silently needs free disk space next to the source), the directory is
// presented as a virtual concatenation of its regular files. A manifest (list
// of relative paths + sizes) defines a flat offset space over that
// concatenation, so the existing chunked RANGE protocol, resume machinery and
// SHA-256 verification work on it unchanged. The receiver fetches the manifest
// in-band (MANIFEST command) and writes ranges straight into the destination
// files — no archive on either side.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type manifestEntry struct {
	Path string `json:"p"`           // relative path, forward slashes
	Size int64  `json:"s,omitempty"` // regular files only
	Mode uint32 `json:"m,omitempty"` // permission bits
	Dir  bool   `json:"d,omitempty"`
}

// scanEntries/scanBytes count buildManifest progress (one walk per process).
var scanEntries, scanBytes atomic.Int64

// layoutDone counts createDirLayout progress (manifest entries created).
var layoutDone atomic.Int64

// buildManifest walks root and snapshots its directories and regular files.
// Walk order (lexical) is deterministic, so an unchanged directory produces an
// identical manifest across sender restarts, which keeps resume working.
// Irregular entries (symlinks, devices) are skipped, as are unreadable entries
// below root (a whole-drive walk always hits some ACL'd dirs). skipSystem drops
// Hidden+System entries directly in root (System Volume Information,
// $RECYCLE.BIN, pagefile.sys, ...) — used when sending a whole drive.
// WalkDir, not Walk: on Windows the entry info comes from the directory
// listing itself, while Walk lstats every file (3-4x slower on 800k files).
// Progress goes to scanEntries/scanBytes for the "preparing" spinner.
func buildManifest(root string, skipSystem bool) ([]manifestEntry, int64, error) {
	var man []manifestEntry
	var total int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p == root || !os.IsPermission(walkErr) {
				return walkErr
			}
			log.Printf("warning: skipping %s: %v", p, walkErr)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // vanished since the listing
		}
		if skipSystem && !strings.Contains(rel, string(filepath.Separator)) && isSystemHidden(info) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		e := manifestEntry{Path: filepath.ToSlash(rel), Mode: uint32(info.Mode() & os.ModePerm)}
		switch {
		case info.IsDir():
			e.Dir = true
		case info.Mode().IsRegular():
			e.Size = info.Size()
			total += e.Size
			scanBytes.Add(e.Size)
		default:
			return nil
		}
		man = append(man, e)
		scanEntries.Add(1)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return man, total, nil
}

func encodeManifest(man []manifestEntry) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(gw).Encode(man); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeManifest(data []byte) ([]manifestEntry, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var man []manifestEntry
	if err := json.NewDecoder(gz).Decode(&man); err != nil {
		return nil, err
	}
	return man, nil
}

// manifestSHA identifies a manifest for resume purposes. Computed over the
// plain JSON (not the gzip bytes, whose encoding could vary across versions).
func manifestSHA(man []manifestEntry) string {
	j, _ := json.Marshal(man)
	return fmt.Sprintf("%x", sha256.Sum256(j))
}

// sanitizeRelPath validates a manifest path received from the remote side:
// relative, forward slashes, no "..", no volume names or ADS colons.
func sanitizeRelPath(p string) error {
	if p == "" || strings.ContainsAny(p, ":\x00") || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return fmt.Errorf("invalid manifest path: %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid manifest path: %q", p)
		}
	}
	return nil
}

// dirFiles is the shared offset map over the manifest's regular files: file i
// occupies [offs[i], offs[i]+size) in the virtual concatenation. Immutable
// after construction, so dirSource/dirWriter instances share it. The full
// manifest (dirs and empty files included) is kept too — the web layer needs
// it to lay out tar directory entries.
type dirFiles struct {
	root  string
	man   []manifestEntry // full manifest, walk order
	files []manifestEntry // regular non-empty entries, walk order
	offs  []int64
	manGz []byte // encoded manifest, served via the MANIFEST command (sender side)
}

func newDirFiles(root string, man []manifestEntry) *dirFiles {
	d := &dirFiles{root: root, man: man}
	var off int64
	for _, e := range man {
		if e.Dir || e.Size <= 0 {
			continue
		}
		d.files = append(d.files, e)
		d.offs = append(d.offs, off)
		off += e.Size
	}
	return d
}

// locate returns the index of the file containing virtual offset off.
func (d *dirFiles) locate(off int64) int {
	return sort.Search(len(d.offs), func(i int) bool { return d.offs[i] > off }) - 1
}

func (d *dirFiles) entryPath(i int) string {
	return filepath.Join(d.root, filepath.FromSlash(d.files[i].Path))
}

// dirSource reads the virtual concatenation. ReadAt is mutex-guarded because
// hashFileConcurrent calls it from several goroutines at once; connections
// still clone their own instance so they don't serialize on each other.
type dirSource struct {
	*dirFiles
	mu     sync.Mutex
	curIdx int
	cur    *os.File
}

func newDirSource(root string, man []manifestEntry) *dirSource {
	return &dirSource{dirFiles: newDirFiles(root, man), curIdx: -1}
}

// clone shares the immutable offset map but has its own handle cache.
func (d *dirSource) clone() *dirSource {
	return &dirSource{dirFiles: d.dirFiles, curIdx: -1}
}

func (d *dirSource) file(i int) (*os.File, error) {
	if d.cur != nil && d.curIdx == i {
		return d.cur, nil
	}
	if d.cur != nil {
		d.cur.Close()
		d.cur, d.curIdx = nil, -1
	}
	f, err := os.Open(d.entryPath(i))
	if err != nil {
		return nil, err
	}
	d.cur, d.curIdx = f, i
	return f, nil
}

func (d *dirSource) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cur != nil {
		d.cur.Close()
		d.cur, d.curIdx = nil, -1
	}
	return nil
}

func (d *dirSource) ReadAt(p []byte, off int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	total := 0
	for len(p) > 0 {
		i := d.locate(off)
		if i < 0 || i >= len(d.files) {
			return total, io.EOF
		}
		local := off - d.offs[i]
		avail := d.files[i].Size - local
		if avail <= 0 {
			return total, io.EOF
		}
		n := int64(len(p))
		if n > avail {
			n = avail
		}
		f, err := d.file(i)
		if err != nil {
			return total, err
		}
		rn, err := f.ReadAt(p[:n], local)
		total += rn
		if err != nil {
			return total, err
		}
		p = p[rn:]
		off += int64(rn)
	}
	return total, nil
}

// dirWriter writes the virtual concatenation into the destination tree. One
// instance per worker (one-handle cache, not concurrency-safe); parallel
// workers on the same file use separate handles, which is fine with WriteAt.
type dirWriter struct {
	*dirFiles
	curIdx int
	cur    *os.File
}

func newDirWriter(root string, man []manifestEntry) *dirWriter {
	return &dirWriter{dirFiles: newDirFiles(root, man), curIdx: -1}
}

func (d *dirWriter) file(i int) (*os.File, error) {
	if d.cur != nil && d.curIdx == i {
		return d.cur, nil
	}
	if d.cur != nil {
		d.cur.Close()
		d.cur, d.curIdx = nil, -1
	}
	f, err := os.OpenFile(d.entryPath(i), os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	d.cur, d.curIdx = f, i
	return f, nil
}

func (d *dirWriter) Close() error {
	if d.cur != nil {
		err := d.cur.Close()
		d.cur, d.curIdx = nil, -1
		return err
	}
	return nil
}

func (d *dirWriter) WriteAt(p []byte, off int64) (int, error) {
	total := 0
	for len(p) > 0 {
		i := d.locate(off)
		if i < 0 || i >= len(d.files) {
			return total, fmt.Errorf("write beyond manifest at offset %d", off)
		}
		local := off - d.offs[i]
		avail := d.files[i].Size - local
		n := int64(len(p))
		if n > avail {
			n = avail
		}
		f, err := d.file(i)
		if err != nil {
			return total, err
		}
		wn, err := f.WriteAt(p[:n], local)
		total += wn
		if err != nil {
			return total, err
		}
		p = p[wn:]
		off += int64(wn)
	}
	return total, nil
}

// createDirLayout validates the manifest and pre-creates the destination tree:
// directories, and every file truncated to its final size (idempotent on
// resume — truncating to the same size preserves existing bytes).
// Files are created by 8 goroutines: one-by-one creation runs ~3.5k files/s,
// i.e. minutes of silence before the first byte on a whole drive. Progress
// (entries done) goes to layoutDone for the receiver's spinner.
// Returns pre: per manifest entry, the size the file had before this call
// (0 if it was created), so already-present data can be verified, not re-sent.
func createDirLayout(root string, man []manifestEntry) ([]int64, error) {
	layoutDone.Store(0)
	for _, e := range man {
		if err := sanitizeRelPath(e.Path); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		return nil, err
	}
	pre := make([]int64, len(man))
	var files []int
	for i, e := range man {
		if !e.Dir {
			files = append(files, i)
			continue
		}
		dirMode := os.FileMode(e.Mode)
		if dirMode == 0 || dirMode == 0644 {
			dirMode = 0755
		}
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(e.Path)), dirMode); err != nil {
			return nil, err
		}
		layoutDone.Add(1)
	}

	create := func(i int) error {
		e := man[i]
		target := filepath.Join(root, filepath.FromSlash(e.Path))
		mode := os.FileMode(e.Mode)
		if mode == 0 {
			mode = 0644
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		if fi, err := f.Stat(); err == nil {
			pre[i] = fi.Size()
		}
		if err := f.Truncate(e.Size); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	var (
		wg       sync.WaitGroup
		failed   atomic.Bool
		errOnce  sync.Once
		firstErr error
	)
	jobs := make(chan int)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if failed.Load() {
					continue
				}
				if err := create(i); err != nil {
					errOnce.Do(func() { firstErr = err })
					failed.Store(true)
					continue
				}
				layoutDone.Add(1)
			}
		}()
	}
	for _, i := range files {
		if failed.Load() {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return pre, firstErr
}

// preCovered marks the chunks (uniform chunkSize, n of them) whose whole range
// was already on disk before createDirLayout, per its pre sizes. Only these are
// worth a SUM check; everything else is known-missing and just downloaded.
func preCovered(man []manifestEntry, pre []int64, chunkSize int64, n int) []bool {
	cand := make([]bool, n)
	for k := range cand {
		cand[k] = true
	}
	var off int64
	for i, e := range man {
		if e.Dir || e.Size <= 0 {
			continue
		}
		if c := pre[i]; c < e.Size {
			for k := (off + c) / chunkSize; k <= (off+e.Size-1)/chunkSize; k++ {
				cand[k] = false
			}
		}
		off += e.Size
	}
	return cand
}

const maxManifestBytes = 256 << 20

// fetchManifest asks the sender for the directory manifest over a fresh
// transfer connection (MANIFEST command).
func fetchManifest(getConn func() (net.Conn, *bufio.Reader, error)) ([]manifestEntry, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		c, br, err := getConn()
		if err != nil {
			lastErr = err
			time.Sleep(time.Second)
			continue
		}
		man, err := requestManifest(c, br)
		_, _ = io.WriteString(c, "DONE\n")
		c.Close()
		if err == nil {
			return man, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func requestManifest(c net.Conn, br *bufio.Reader) ([]manifestEntry, error) {
	if _, err := io.WriteString(c, "MANIFEST\n"); err != nil {
		return nil, err
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	var n int64
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "MANIFEST %d", &n); err != nil {
		return nil, fmt.Errorf("unexpected manifest reply: %q", strings.TrimSpace(line))
	}
	if n <= 0 || n > maxManifestBytes {
		return nil, fmt.Errorf("unreasonable manifest size: %d", n)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(br, data); err != nil {
		return nil, err
	}
	return decodeManifest(data)
}
