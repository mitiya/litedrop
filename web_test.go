package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mkTree builds a small directory tree: a nested dir, an empty file, a file
// with a name longer than 100 bytes (GNU longname) and a couple of plain ones.
func mkTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	long := "deep/nested/" + repeat("segment", 12) + "/long.bin"
	files := map[string]string{
		"a.txt":         "hello litedrop\n",
		"sub/b.bin":     repeat("x", 4000),
		"sub/empty.txt": "",
		long:            repeat("y", 1000),
	}
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func repeat(s string, n int) string {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		b.WriteString(s)
	}
	return b.String()
}

// TestTarLayoutRoundTrip reads the whole virtual tar back with archive/tar and
// checks that every manifest entry shows up with the right name, size and data.
func TestTarLayoutRoundTrip(t *testing.T) {
	root := mkTree(t)
	man, _, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}
	d := newDirFiles(root, man)
	layout, err := buildTarLayout(d)
	if err != nil {
		t.Fatal(err)
	}
	src := newTarSource(d, layout)
	defer src.Close()

	tr := tar.NewReader(io.NewSectionReader(src, 0, layout.total))
	seen := make(map[string]string)
	var dirs []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if h.Typeflag == tar.TypeDir {
			dirs = append(dirs, h.Name)
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", h.Name, err)
		}
		if int64(len(data)) != h.Size {
			t.Fatalf("%s: got %d bytes, header says %d", h.Name, len(data), h.Size)
		}
		seen[h.Name] = string(data)
	}

	// Every non-dir manifest entry must be present with the right contents.
	for _, e := range man {
		if e.Dir {
			continue
		}
		got, ok := seen[e.Path]
		if !ok {
			t.Fatalf("tar is missing %s", e.Path)
		}
		if int64(len(got)) != e.Size {
			t.Fatalf("%s: tar data %d bytes, manifest says %d", e.Path, len(got), e.Size)
		}
	}
	// Directories must be in the archive so "tar xf" can rebuild the tree.
	if len(dirs) == 0 {
		t.Fatal("tar has no directory entries")
	}
	wantDirs := 0
	for _, e := range man {
		if e.Dir {
			wantDirs++
		}
	}
	if len(dirs) != wantDirs {
		t.Fatalf("tar has %d dir entries, manifest has %d", len(dirs), wantDirs)
	}
	// The long name must survive intact (GNU longname block).
	longName := "deep/nested/" + repeat("segment", 12) + "/long.bin"
	if _, ok := seen[longName]; !ok {
		t.Fatalf("long name missing from tar: %s", longName)
	}
	// Total size must be a whole number of blocks and end with two zero blocks.
	if layout.total%tarBlockSize != 0 {
		t.Fatalf("tar total %d is not block aligned", layout.total)
	}
	tail := make([]byte, 2*tarBlockSize)
	if _, err := src.ReadAt(tail, layout.total-int64(len(tail))); err != nil {
		t.Fatalf("read tail: %v", err)
	}
	for _, b := range tail {
		if b != 0 {
			t.Fatal("tar does not end with two zero blocks")
		}
	}
}

// TestTarLayoutLongnameOffsets checks that a >100 byte name shifts the data
// offset by exactly the header size archive/tar writes for it.
func TestTarLayoutLongnameOffsets(t *testing.T) {
	root := mkTree(t)
	man, _, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}
	d := newDirFiles(root, man)
	layout, err := buildTarLayout(d)
	if err != nil {
		t.Fatal(err)
	}
	src := newTarSource(d, layout)
	defer src.Close()

	longName := "deep/nested/" + repeat("segment", 12) + "/long.bin"
	i, ok := layout.lookup(longName)
	if !ok {
		t.Fatalf("lookup failed for %s", longName)
	}
	te := layout.entries[i]
	if te.hdrSize <= tarBlockSize {
		t.Fatalf("long name header is %d bytes, expected a longname block", te.hdrSize)
	}
	hdr := make([]byte, te.hdrSize)
	if _, err := src.ReadAt(hdr, te.hdrOff); err != nil {
		t.Fatalf("read header: %v", err)
	}
	// The longname block's typeflag must be 'L' at offset 156 of block 0.
	if hdr[156] != 'L' {
		t.Fatalf("longname typeflag is %q, want 'L'", hdr[156])
	}
	data := make([]byte, te.dataSize)
	if _, err := src.ReadAt(data, te.dataOff); err != nil {
		t.Fatalf("read data: %v", err)
	}
	if len(data) != int(te.dataSize) {
		t.Fatalf("short data read: %d of %d", len(data), te.dataSize)
	}
	for _, b := range data {
		if b != 'y' {
			t.Fatal("data offset is misaligned for the long-name entry")
		}
	}
}

func newTestWebServer(t *testing.T, root string, token string) *webServer {
	t.Helper()
	man, total, err := buildManifest(root, false)
	if err != nil {
		t.Fatal(err)
	}
	d := newDirFiles(root, man)
	layout, err := buildTarLayout(d)
	if err != nil {
		t.Fatal(err)
	}
	return &webServer{
		token:   token,
		root:    root,
		name:    filepath.Base(root),
		files:   man,
		layout:  layout,
		tarSrc:  newTarSource(d, layout),
		srcSize: total,
	}
}

// TestWebRangeAndAuth exercises the HTTP layer: capability 404s, the tar gets
// Content-Length + Accept-Ranges, and a Range request returns 206 with the
// right slice (this is what makes wget -c work).
func TestWebRangeAndAuth(t *testing.T) {
	root := mkTree(t)
	const token = "12345-67890-11111-22222"
	ws := newTestWebServer(t, root, token)
	defer ws.tarSrc.Close()
	srv := httptest.NewServer(ws.handler())
	defer srv.Close()

	// Wrong or missing capability segment must look like an ordinary 404.
	for _, p := range []string{"/", "/files.tar", "/00000-00000-00000-00000/files.tar"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d, want 404", p, resp.StatusCode)
		}
	}

	base := srv.URL + "/" + token + "/"
	full, err := http.Get(base + "files.tar")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(full.Body)
	full.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if full.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", full.StatusCode)
	}
	if full.ContentLength != ws.layout.total {
		t.Fatalf("Content-Length %d, want %d", full.ContentLength, ws.layout.total)
	}
	if full.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatal("no Accept-Ranges header")
	}
	if int64(len(body)) != ws.layout.total {
		t.Fatalf("body %d bytes, want %d", len(body), ws.layout.total)
	}

	// Suffix range, i.e. what wget -c sends when resuming.
	start := ws.layout.total / 2
	req, err := http.NewRequest(http.MethodGet, base+"files.tar", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("range status %d, want 206", resp.StatusCode)
	}
	want := fmt.Sprintf("bytes %d-%d/%d", start, ws.layout.total-1, ws.layout.total)
	if got := resp.Header.Get("Content-Range"); got != want {
		t.Fatalf("Content-Range %q, want %q", got, want)
	}
	tail, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(tail)) != ws.layout.total-start {
		t.Fatalf("range body %d bytes, want %d", len(tail), ws.layout.total-start)
	}
	if !bytes.Equal(tail, body[start:]) {
		t.Fatal("range body does not match the corresponding slice of the full tar")
	}

	// A single file out of the tree, and the index page.
	fileResp, err := http.Get(base + "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	fbody, _ := io.ReadAll(fileResp.Body)
	fileResp.Body.Close()
	if fileResp.StatusCode != http.StatusOK || string(fbody) != "hello litedrop\n" {
		t.Fatalf("a.txt: status %d, body %q", fileResp.StatusCode, fbody)
	}
	idxResp, err := http.Get(base)
	if err != nil {
		t.Fatal(err)
	}
	ibody, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK || !bytes.Contains(ibody, []byte(ws.layout.base+".tar")) {
		t.Fatalf("index: status %d", idxResp.StatusCode)
	}

	// The same archive under the directory's own name, so wget names the saved
	// file after the directory instead of "files.tar".
	alias := base + ws.layout.base + ".tar"
	alResp, err := http.Get(alias)
	if err != nil {
		t.Fatal(err)
	}
	abody, _ := io.ReadAll(alResp.Body)
	alResp.Body.Close()
	if alResp.StatusCode != http.StatusOK || !bytes.Equal(abody, body) {
		t.Fatalf("%s: status %d, %d bytes, want 200 and %d", alias, alResp.StatusCode, len(abody), len(body))
	}
	if cd := alResp.Header.Get("Content-Disposition"); !strings.Contains(cd, ws.layout.base+".tar") {
		t.Fatalf("%s: Content-Disposition %q", alias, cd)
	}
	if r404, err := http.Get(base + "no-such-file.bin"); err != nil {
		t.Fatal(err)
	} else {
		r404.Body.Close()
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown path: status %d, want 404", r404.StatusCode)
		}
	}
}

// TestWebSingleFile checks the raw-GET path for a lone file: both the bare
// capability URL and the filename URL hand back the file itself.
func TestWebSingleFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "note.txt")
	const content = "single file payload"
	if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	const token = "99999-88888-77777-66666"
	ws := &webServer{
		token:   token,
		name:    "note.txt",
		srcPath: src,
		srcSize: int64(len(content)),
		layout:  &tarLayout{base: "note.txt"},
	}
	srv := httptest.NewServer(ws.handler())
	defer srv.Close()

	for _, p := range []string{"/" + token + "/", "/" + token + "/note.txt"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", p, resp.StatusCode)
		}
		if resp.ContentLength != int64(len(content)) {
			t.Fatalf("%s: Content-Length %d", p, resp.ContentLength)
		}
		if string(body) != content {
			t.Fatalf("%s: body %q", p, body)
		}
		if resp.Header.Get("Accept-Ranges") != "bytes" {
			t.Fatalf("%s: no Accept-Ranges", p)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "note.txt") {
			t.Fatalf("%s: Content-Disposition %q", p, cd)
		}
	}
}

// TestWebLinks checks that a printed URL is only the capability segment: both a
// file's and a directory's link end with "/<token>/", so a code dictated over
// the phone can be typed as-is. The payload name goes in Content-Disposition.
// Live() tracks bytes while a body is still streaming and drops back to zero
// when the request ends; statusLine is the line the sender prints once a second.
func TestWebLiveProgress(t *testing.T) {
	root := mkTree(t)
	const token = "12345-67890-11111-22222"
	ws := newTestWebServer(t, root, token)
	defer ws.tarSrc.Close()

	rec := httptest.NewRecorder()
	cw := &countWriter{ResponseWriter: rec, s: ws}
	if _, err := cw.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if got := ws.Live(); got != 10 {
		t.Fatalf("Live after write = %d, want 10", got)
	}
	if line := ws.statusLine(time.Now()); !strings.Contains(line, "[") || !strings.Contains(line, "]") {
		t.Fatalf("statusLine must render a progress bar while bytes are in flight, got %q", line)
	}
	// serve() subtracts the written bytes when the request ends; do the same so
	// the direct-write check above does not leak into the handler check below.
	atomic.AddInt64(&ws.live, -cw.n)

	srv := httptest.NewServer(ws.handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/" + token + "/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("status %d, body %d bytes", resp.StatusCode, len(body))
	}
	if got := ws.Live(); got != 0 {
		t.Fatalf("Live after request = %d, want 0", got)
	}
	if ws.statusLine(time.Now()) != "" {
		t.Fatal("statusLine must be empty with nothing in flight")
	}
	if served, _ := ws.Stats(); served < int64(len(body)) {
		t.Fatalf("served %d, want >= %d", served, len(body))
	}
}

func TestWebStatusLineFormat(t *testing.T) {
	old := colorEnabled
	colorEnabled = false
	defer func() { colorEnabled = old }()

	ws := &webServer{srcSize: 100 << 20}
	now := time.Now()
	atomic.StoreInt64(&ws.live, 10<<20)
	if got := ws.statusLine(now); !strings.HasPrefix(got, "[http] 10.0 MiB / 100.0 MiB (10.0%)") {
		t.Fatalf("first sample = %q", got)
	}
	atomic.StoreInt64(&ws.live, 20<<20)
	got := ws.statusLine(now.Add(time.Second))
	want := "[http] 20.0 MiB / 100.0 MiB (20.0%)  10.0 MiB/s (83.9 Mbit/s)  ETA 8s"
	if got != want {
		t.Fatalf("second sample = %q, want %q", got, want)
	}
}

func TestWebASCIIName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"report.zip", "report.zip"},
		{"my file v2.tar", "my file v2.tar"},
		{`a"b\c.txt`, "a_b_c.txt"},
		{"sub/dir/name.bin", "name.bin"},
		{"报告.pdf", "______.pdf"}, // one "_" per UTF-8 byte, extension survives
	} {
		if got := webASCIIName(c.in); got != c.want {
			t.Errorf("webASCIIName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSplitLinks(t *testing.T) {
	links := []webLink{
		{"http://upnp/", "upnp"},
		{"http://lan1/", "lan"},
		{"http://lan2/", "lan"},
		{"http://lan3/", "lan"},
	}
	shown, hidden := splitLinks(links, false)
	if len(shown) != 2 || hidden != 2 {
		t.Fatalf("shown=%d hidden=%d, want 2 and 2", len(shown), hidden)
	}
	if shown[0].Note != "upnp" || shown[1].URL != "http://lan1/" {
		t.Fatalf("unexpected shown links: %+v", shown)
	}
	shown, hidden = splitLinks(links, true)
	if len(shown) != 4 || hidden != 0 {
		t.Fatalf("debug: shown=%d hidden=%d, want 4 and 0", len(shown), hidden)
	}
}

func TestWebLinks(t *testing.T) {
	const token = "12345-67890-11111-22222"
	maps := []portMapping{{Addr: "198.51.100.10:16788", Via: "upnp"}}

	for _, ws := range []*webServer{
		{name: "отчёт.zip", srcPath: "x"},
		{name: "wdemo", root: "wdemo"},
	} {
		links := webLinks(16788, token, maps)
		if len(links) == 0 {
			t.Fatal("no links")
		}
		if !strings.HasSuffix(links[0].URL, "198.51.100.10:16788/"+token+"/") {
			t.Fatalf("%s link %q, want it to end with the capability segment", ws.name, links[0].URL)
		}
	}

	if webLinks(0, token, maps) != nil {
		t.Fatal("links with no port should be nil")
	}
}

// TestUploadFormPage guards the upload page template: it must format without
// Sprintf artifacts and its inline JS must stay a complete XHR sequence — a
// missing x.open() made send() throw and silently disabled the progress bar.
func TestUploadFormPage(t *testing.T) {
	page := fmt.Sprintf(uploadFormHTML, version, "/seg/", "http://h/seg/")
	for _, want := range []string{"new XMLHttpRequest", "x.open(", "x.send(fd)", "return false", "function up()"} {
		if !strings.Contains(page, want) {
			t.Fatalf("upload page JS is missing %q", want)
		}
	}
	if strings.Contains(page, "%!") {
		t.Fatal("upload page has Sprintf format artifacts")
	}
}

// TestWebCapabilitySegment checks the URL secret: the short token is reused
// verbatim (dashes and all) and a fallback is random when there is no token.
func TestWebCapabilitySegment(t *testing.T) {
	const token = "12345-67890-11111-22222"
	seg, err := webCapabilitySegment(token)
	if err != nil {
		t.Fatal(err)
	}
	if seg != token {
		t.Fatalf("segment %q, want the short token verbatim", seg)
	}
	a, err := webCapabilitySegment("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := webCapabilitySegment("")
	if err != nil {
		t.Fatal(err)
	}
	wantLen := shortTokenGroupSize*shortTokenGroups + shortTokenGroups - 1 // dashes included
	if a == b || len(a) != wantLen || strings.Count(a, "-") != shortTokenGroups-1 {
		t.Fatalf("fallback segments %q / %q are not random grouped short-token-style secrets", a, b)
	}
}

// TestParseByteRange covers the range parsing used for idle accounting.
func TestParseByteRange(t *testing.T) {
	cases := []struct {
		rng  string
		size int64
		lo   int64
		hi   int64
		ok   bool
	}{
		{"bytes=100-", 1000, 100, 999, true},
		{"bytes=0-499", 1000, 0, 499, true},
		{"bytes=-200", 1000, 800, 999, true},
		{"bytes=500-200", 1000, 0, 0, false},
		{"bytes=1000-", 1000, 0, 0, false},
		{"", 1000, 0, 0, false},
		{"bytes=100-", 0, 0, 0, false},
	}
	for _, c := range cases {
		lo, hi, ok := parseByteRange(c.rng, c.size)
		if ok != c.ok || (ok && (lo != c.lo || hi != c.hi)) {
			t.Fatalf("parseByteRange(%q, %d) = %d,%d,%v; want %d,%d,%v", c.rng, c.size, lo, hi, ok, c.lo, c.hi, c.ok)
		}
	}
}
