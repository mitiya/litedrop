package main

// Plain-HTTP fallback for the case where a port got mapped outward (NAT-PMP or
// UPnP): anyone with a browser, wget or curl can grab the data without
// litedrop. A single file is served as a raw GET. A directory is served as an
// on-the-fly, uncompressed tar: the tar bytes are laid out in a virtual offset
// space (header + data + zero padding) read through ReadAt, exactly like the
// raw directory concatenation in dir.go. Because that layout is fixed and
// deterministic, http.ServeContent gives Content-Length, Accept-Ranges,
// Range/206 and wget -c resume for free — no archive is ever written to disk,
// so there is no 2x disk usage on the sender.
//
// The URL carries a capability segment derived from the short token, so a
// wrong or missing segment is a plain 404 rather than a 403 that advertises
// something worth attacking. Nothing here may print to the console: on Windows
// a console click (QuickEdit selection) blocks console writes, and a handler
// blocked on a print would stall the transfer too. Handlers only update
// counters.

import (
	"archive/tar"
	"bytes"
	"crypto/subtle"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tarBlockSize = 512
	// webReadChunk bounds a single ReadAt so one HTTP write can't straddle an
	// unbounded number of tiny manifest entries.
	webReadChunk = 256 << 10
)

// tarEntry is one entry of the virtual tar.
type tarEntry struct {
	path     string // manifest path, no trailing slash
	hdrOff   int64
	hdrSize  int64
	dataOff  int64 // -1 when the entry carries no data
	dataSize int64
	padSize  int64
	fileIdx  int // index into dirFiles.files, -1 for dirs and empty files
	dir      bool
	mode     int64
	size     int64
}

// tarHeaderSize is the byte size of th's header as written by archive/tar in
// forced GNU format: one block, or a GNU 'L' long-name block (two blocks plus
// the name padded to a block multiple) when the name exceeds 100 bytes.
func tarHeaderSize(th *tar.Header) int64 {
	if len(th.Name) <= 100 {
		return tarBlockSize
	}
	l := int64(len(th.Name) + 1) // name plus NUL
	return 2*tarBlockSize + ((l+tarBlockSize-1)/tarBlockSize)*tarBlockSize
}

// tarLayout is the immutable offset map of the virtual tar. The path index is
// built on demand: a whole-drive manifest can hold 800k entries, and the map
// costs more than the layout itself, while most downloads only ask for the tar.
type tarLayout struct {
	entries   []tarEntry
	index     map[string]int
	indexOnce sync.Once
	dataEnd   int64 // end of the last entry, before the two zero blocks
	total     int64
	mtime     time.Time
	base      string // archive download name without extension
}

// lookup maps a manifest path to its entries index.
func (l *tarLayout) lookup(p string) (int, bool) {
	l.indexOnce.Do(func() {
		l.index = make(map[string]int, len(l.entries))
		for i, te := range l.entries {
			l.index[te.path] = i
		}
	})
	i, ok := l.index[p]
	return i, ok
}

func tarBaseName(root string) string {
	base := filepath.Base(filepath.Clean(root))
	if base == "." || base == "/" || base == string(filepath.Separator) || base == "" {
		return "files"
	}
	return sanitizeWebName(base)
}

// sanitizeWebName makes a name safe to put in a filename/URL segment.
func sanitizeWebName(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', 0:
			return '_'
		}
		return r
	}, s)
	if s == "" || s == "." || s == ".." {
		return "files"
	}
	return s
}

// buildTarLayout lays out the tar for a directory payload. Entries follow the
// manifest's walk order, so a directory precedes its contents and a plain
// "tar xf" recreates the tree.
func buildTarLayout(d *dirFiles) (*tarLayout, error) {
	l := &tarLayout{base: tarBaseName(d.root)}
	if fi, err := os.Stat(d.root); err == nil {
		l.mtime = fi.ModTime()
	} else {
		l.mtime = time.Now()
	}
	off := int64(0)
	fileIdx := 0
	for _, e := range d.man {
		name := e.Path
		mode := int64(e.Mode & 0777)
		th := &tar.Header{Name: name, ModTime: l.mtime, Format: tar.FormatGNU}
		te := tarEntry{path: e.Path, dataOff: -1, fileIdx: -1, dir: e.Dir, mode: mode}
		if e.Dir {
			if !strings.HasSuffix(name, "/") {
				name += "/"
			}
			th.Name = name
			th.Typeflag = tar.TypeDir
			th.Mode = 0755
			te.mode = 0755
		} else {
			if mode == 0 {
				mode = 0644
				th.Mode = mode
				te.mode = mode
			}
			th.Size = e.Size
		}
		hs := tarHeaderSize(th)
		te.hdrOff = off
		te.hdrSize = hs
		te.size = e.Size
		off += hs
		if !e.Dir && e.Size > 0 {
			// fileIdx indexes dirFiles.files, which keeps exactly the same
			// subset (regular, non-empty) in the same walk order.
			te.fileIdx = fileIdx
			fileIdx++
			te.dataOff = off
			te.dataSize = e.Size
			off += e.Size
			if rem := e.Size % tarBlockSize; rem != 0 {
				te.padSize = tarBlockSize - rem
				off += te.padSize
			}
		}
		l.entries = append(l.entries, te)
	}
	// A tar ends with two zero blocks; ServeContent needs the real size.
	l.dataEnd = off
	l.total = off + 2*tarBlockSize
	return l, nil
}

// tarSource reads the virtual tar. Like dirSource it caches one file handle;
// callers clone per request so they don't serialize on each other.
type tarSource struct {
	*dirFiles
	layout *tarLayout
	mu     sync.Mutex
	curIdx int
	cur    *os.File
}

func newTarSource(d *dirFiles, l *tarLayout) *tarSource {
	return &tarSource{dirFiles: d, layout: l, curIdx: -1}
}

// clone shares the layout and offset map but keeps its own handle cache.
func (t *tarSource) clone() *tarSource {
	return &tarSource{dirFiles: t.dirFiles, layout: t.layout, curIdx: -1}
}

func (t *tarSource) file(i int) (*os.File, error) {
	if t.cur != nil && t.curIdx == i {
		return t.cur, nil
	}
	if t.cur != nil {
		t.cur.Close()
		t.cur, t.curIdx = nil, -1
	}
	f, err := os.Open(t.entryPath(i))
	if err != nil {
		return nil, err
	}
	t.cur, t.curIdx = f, i
	return f, nil
}

func (t *tarSource) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil {
		t.cur.Close()
		t.cur, t.curIdx = nil, -1
	}
	return nil
}

// entryAt returns the entry covering virtual offset off.
func (l *tarLayout) entryAt(off int64) (tarEntry, bool) {
	if off >= l.dataEnd {
		return tarEntry{}, false // end-of-archive zero blocks
	}
	lo, hi := 0, len(l.entries)
	for lo < hi {
		mid := (lo + hi) / 2
		if l.entries[mid].hdrOff <= off {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == 0 {
		return tarEntry{}, false
	}
	return l.entries[lo-1], true
}

func (t *tarSource) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= t.layout.total {
		return 0, io.EOF
	}
	if len(p) > webReadChunk {
		p = p[:webReadChunk]
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	total := 0
	for len(p) > 0 {
		if off >= t.layout.total {
			return total, io.EOF
		}
		te, ok := t.layout.entryAt(off)
		if !ok { // end-of-archive zero blocks
			n := copy(p, zeroBlock[:])
			p = p[n:]
			off += int64(n)
			total += n
			continue
		}
		var n int
		var err error
		switch {
		case off < te.hdrOff+te.hdrSize:
			n, err = t.readHeader(p, te, off)
		case off < te.dataOff+te.dataSize:
			n, err = t.readData(p, te, off)
		default:
			n, err = t.readPad(p, te, off)
		}
		if n > 0 {
			p = p[n:]
			off += int64(n)
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

var zeroBlock = make([]byte, tarBlockSize)

// readHeader renders te's header on demand (caching every header would cost
// half a kilobyte per file, i.e. hundreds of MB for a whole drive).
func (t *tarSource) readHeader(p []byte, te tarEntry, off int64) (int, error) {
	th := &tar.Header{
		Name:    te.path,
		Mode:    te.mode,
		Size:    te.size,
		ModTime: t.layout.mtime,
		Format:  tar.FormatGNU,
	}
	if te.dir {
		if !strings.HasSuffix(th.Name, "/") {
			th.Name += "/"
		}
		th.Typeflag = tar.TypeDir
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(th); err != nil {
		return 0, err
	}
	b := buf.Bytes()
	rel := int(off - te.hdrOff)
	if rel >= len(b) {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, b[rel:])
	return n, nil
}

func (t *tarSource) readData(p []byte, te tarEntry, off int64) (int, error) {
	if te.fileIdx < 0 {
		return 0, io.EOF
	}
	local := off - te.dataOff
	avail := te.dataSize - local
	n := int64(len(p))
	if n > avail {
		n = avail
	}
	f, err := t.file(te.fileIdx)
	if err != nil {
		return 0, err
	}
	rn, rerr := f.ReadAt(p[:n], local)
	if rn == int(n) {
		rerr = nil
	}
	return rn, rerr
}

func (t *tarSource) readPad(p []byte, te tarEntry, off int64) (int, error) {
	rel := off - (te.dataOff + te.dataSize)
	avail := te.padSize - rel
	if avail <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > avail {
		n = avail
	}
	for i := int64(0); i < n; i++ {
		p[i] = 0
	}
	return int(n), nil
}

// webServer is the plain-HTTP fallback listener.
type webServer struct {
	token  string // capability segment of the URL path
	root   string // directory being sent ("" for a single file)
	name   string // payload name (file name, or dir base name)
	files  []manifestEntry
	layout *tarLayout
	tarSrc *tarSource

	srcPath string // single file
	srcSize int64
	// upload is the upload-mode state (nil for a download server)
	upload *uploadState
	// outDir is the directory uploads are saved into (upload mode only).
	outDir string
	// uploadTotal is the in-flight HTTP Content-Length while an upload is
	// streaming, so the progress bar can show it.
	uploadTotal int64
	// live is the byte sum of the payload writes currently in flight; declared
	// next to the other 64-bit fields to keep atomic access aligned.
	live int64

	activityCB func(int64)

	active int32 // HTTP requests currently in flight

	mu       sync.Mutex
	served   int64
	requests int
	// rate sample for statusLine; only the sender's wait loop reads it.
	lastSample time.Time
	lastLive   int64

	ln      net.Listener
	httpSrv *http.Server
	release func()
}

func (s *webServer) noteActivity(b int64) {
	if s.activityCB != nil {
		s.activityCB(b)
	}
	s.mu.Lock()
	s.served += b
	s.requests++
	s.mu.Unlock()
}

// Stats reports bytes handed to HTTP clients and the request count.
func (s *webServer) Stats() (int64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served, s.requests
}

// Active reports the number of HTTP requests in flight, so the sender's idle
// timer can tell a browser download from an idle server.
func (s *webServer) Active() int {
	return int(atomic.LoadInt32(&s.active))
}

// Live reports the payload bytes being streamed to clients right now.
func (s *webServer) Live() int64 {
	return atomic.LoadInt64(&s.live)
}

// uploadState tracks files saved by the browser-upload server: which names
// have been written and how many bytes were saved, so the idle timer and
// progress line can report activity without printing from handlers.
type uploadState struct {
	mu     sync.Mutex
	saved  map[string]int64
	upload bool // true while a POST body is in flight
}

func newUploadState() *uploadState {
	return &uploadState{saved: make(map[string]int64)}
}

// save records that a file finished uploading and how many bytes it got. The
// name is sanitized to a bare name, so the upload is always written into the
// out directory itself, never outside it.
func (us *uploadState) save(name string, size int64) {
	us.mu.Lock()
	defer us.mu.Unlock()
	us.saved[name] = size
}

// count returns how many files have been saved so far.
func (us *uploadState) count() int {
	us.mu.Lock()
	defer us.mu.Unlock()
	return len(us.saved)
}

// uploadFormName sanitizes a browser-supplied filename down to a bare name
// usable for writing to disk: it strips any path components, so the file
// always lands inside the out directory.
func uploadFormName(name string) string {
	// The browser may send a path; only the final element should be used.
	name = path.Base(name)
	if name == "" || name == "." || name == ".." {
		return ""
	}
	return name
}

// uploadCSS styles both upload pages (form and result) like the console app:
// dark background, muted grey-green text, plain selectors only so even an old
// browser renders it correctly.
const uploadCSS = `body{background:#151715;color:#c3cfbf;font:14px/1.6 Consolas,"Lucida Console","Courier New",monospace;margin:2rem auto;max-width:46rem;padding:0 1.5rem}
h1{font-size:1.05rem;font-weight:normal;letter-spacing:.08em;color:#e0e6dc;margin:0 0 .2rem}
.rule{color:#465246;margin:0 0 1.2rem}
.mut{color:#84927f}
.err{color:#c97070}
.btn,input[type=submit]{display:inline-block;color:#d7e2d2;background:#1d221d;border:1px solid #5f7259;padding:.35em .9em;margin:.25em .5em .25em 0;cursor:pointer}
input[type=submit]:hover,.btn:hover{background:#2a332a}
#picked{color:#84927f;margin:.15em 0 0}
a{color:#b7ccb1}
pre{margin:.6rem 0}
#bar{margin:.8rem 0;color:#b7ccb1}`

// uploadJS adds the console-style progress bar and the styled "open file"
// button. ES3 only (var/string concat), inline handlers only: runs on old
// engines. The file input itself can't be styled in any browser, so it is
// hidden and a styled <label> opens it. up() resends the form through XHR
// when the browser supports XHR2 upload progress + FormData(form); on old
// browsers (IE9- can't build FormData from a form) the catch returns true
// and the plain form submit uploads as before, just without the bar. The
// finished bar lingers ~0.8s before the result page is written, otherwise
// a fast (small/LAN) upload would erase it before it can be seen.
// shortcut: % is doubled here because uploadJS is inlined into the
// uploadFormHTML template, which goes through fmt.Sprintf.
const uploadJS = `
function hb(n){if(n>=1048576)return (n/1048576).toFixed(1)+' MiB';if(n>=1024)return (n/1024).toFixed(1)+' KiB';return n+' B'}
function pk(el){var t=document.getElementById('picked');try{var fs=el.files,i,n=[];for(i=0;i<fs.length;i++)n.push(fs[i].name);t.innerHTML=n.join(', ')}catch(e){t.innerHTML=el.value}}
function up(){
var f=document.getElementById('upform'),b=document.getElementById('bar'),c=32,i,s,x,fd;
try{
x=new XMLHttpRequest();
if(!x.upload)return true;
x.open('POST',f.action,true);
x.setRequestHeader('Accept','text/html');
fd=new FormData(f);
b.innerHTML='uploading...';
x.upload.onprogress=function(e){
if(!e.lengthComputable)return;
var t=e.total,fl=Math.floor(c*e.loaded/t);s='[';
for(i=0;i<c;i++)s+=i<fl?'#':'.';
b.innerHTML=s+'] '+Math.floor(e.loaded*100/t)+'%%  '+hb(e.loaded)+' of '+hb(t)};
x.onload=function(){s='[';for(i=0;i<c;i++)s+='#';b.innerHTML=s+'] 100%%  saved';setTimeout(function(){document.open();document.write(x.responseText);document.close()},800)};
x.onerror=function(){b.innerHTML='<span class=err>upload failed: connection lost</span>'};
x.send(fd);return false}catch(err){return true}}
`

// uploadFormHTML is the upload form shown to a browser on GET. The action
// attribute is filled in by uploadHandler so it always posts to the same
// capability-protected URL the browser opened.
const uploadFormHTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>litedrop upload</title>
<style>` + uploadCSS + `</style>
<script>` + uploadJS + `</script>
</head>
<body>
<h1>litedrop v%s &mdash; upload</h1>
<p class="rule">=======================================</p>
<p>files posted from this page are saved into the sender's out directory.<br>
<span class="mut">plain http, no password: anyone with this link can upload here</span></p>
<form id="upform" method="POST" enctype="multipart/form-data" action="%s" onsubmit="return up()">
<label class="btn" for="ffile">open file</label>
<input id="ffile" type="file" name="file" multiple style="display:none" onchange="pk(this)">
<input type="submit" value="&gt; upload">
<p id="picked"></p>
</form>
<p id="bar"></p>
<p class="mut">curl: curl -# -F "file=@NAME" "%s"</p>
</body>
</html>
`

// uploadTextGET is shown when curl/wget open the upload link without -F
// (Accept: */*): a plain hint instead of the raw HTML form.
const uploadTextGET = "litedrop v%s \u2014 upload\n\nfiles posted to this URL land in the sender's out directory.\n\npost a file:  curl -# -F \"file=@NAME\" \"%s\"\n"

// statusLine renders live HTTP download progress. Only the sender's wait loop
// calls it (once a second) — a handler must never print, because a Windows
// QuickEdit selection blocks console writes and would stall the transfer.
// Empty string when nothing is in flight. Percent is against the whole payload,
// so it is only meaningful while one client pulls the whole thing; with several
// clients it simply wraps, which is fine for a status line.
func (s *webServer) statusLine(now time.Time) string {
	live := s.Live()
	if live <= 0 {
		s.lastSample = time.Time{}
		return ""
	}
	var speed float64
	speedStr := ""
	if !s.lastSample.IsZero() {
		if dt := now.Sub(s.lastSample).Seconds(); dt > 0 {
			if d := live - s.lastLive; d > 0 {
				speed = float64(d) / dt
				speedStr = fmt.Sprintf("  %s/s (%.1f Mbit/s)", humanBytes(int64(speed)), speed*8/1e6)
			}
		}
	}
	s.lastSample, s.lastLive = now, live
	total := s.payloadSize()
	if total > 0 && live <= total {
		pct := float64(live) * 100 / float64(total)
		tail := speedStr
		if remaining := total - live; remaining > 0 && speed > 0 {
			eta := time.Duration(float64(remaining)/speed) * time.Second
			if eta < time.Minute {
				tail += fmt.Sprintf("  ETA %ds", int(eta.Seconds()))
			} else if eta < time.Hour {
				tail += fmt.Sprintf("  ETA %dm%02ds", int(eta.Minutes()), int(eta.Seconds())%60)
			} else {
				tail += fmt.Sprintf("  ETA %dh%02dm", int(eta.Hours()), int(eta.Minutes())%60)
			}
		}
		return fmt.Sprintf("%s %s / %s (%.1f%%)%s", cyan("[http]"), humanBytes(live), humanBytes(total), pct, dim(tail))
	}
	return fmt.Sprintf("%s %s%s", cyan("[http]"), humanBytes(live), dim(speedStr))
}

// countWriter tallies the bytes a response actually wrote so Live() can show
// progress while a download is still running. Wrapping hides net/http's
// sendfile fast path; the payload is read through tarSource handles anyway.
type countWriter struct {
	http.ResponseWriter
	s *webServer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	if n > 0 {
		c.n += int64(n)
		atomic.AddInt64(&c.s.live, int64(n))
	}
	return n, err
}

func (c *countWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap keeps http.ResponseController (Flush, SetWriteDeadline) reachable.
func (c *countWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// payloadSize is the byte count a client would pull for the whole payload.
func (s *webServer) payloadSize() int64 {
	if s.upload != nil {
		return atomic.LoadInt64(&s.uploadTotal)
	}
	if s.root == "" {
		return s.srcSize
	}
	return s.layout.total
}

// authorized reports whether the request path starts with the capability
// segment. Compared in constant time; a miss is reported as an ordinary 404.
func (s *webServer) authorized(r *http.Request) bool {
	p := strings.Trim(r.URL.Path, "/")
	seg, _, _ := strings.Cut(p, "/")
	return subtle.ConstantTimeCompare([]byte(seg), []byte(s.token)) == 1
}

func (s *webServer) notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "404 page not found\n")
}

// serve hands an object to ServeContent, which computes Content-Length and
// implements HEAD and Range/206 (so wget -c and browser resume work).
func (s *webServer) serve(w http.ResponseWriter, r *http.Request, name string, ra io.ReaderAt, size int64, modTime time.Time) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	// Both name forms: the UTF-8 one for browsers, the plain ASCII one for
	// clients that only read filename= (curl -OJ, wget --content-disposition).
	h.Set("Content-Disposition", "attachment; filename=\""+webASCIIName(name)+"\"; filename*=UTF-8''"+webEscapePath(name))
	h.Set("Accept-Ranges", "bytes")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", guessContentType(name))
	// countWriter, not w: progress must appear while the body is still streaming.
	cw := &countWriter{ResponseWriter: w, s: s}
	http.ServeContent(cw, r, name, modTime, io.NewSectionReader(ra, 0, size))
	atomic.AddInt64(&s.live, -cw.n)
	s.noteActivity(requestedBytes(r, size))
}

func (s *webServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			s.notFound(w)
			return
		}
		if s.upload != nil {
			atomic.AddInt32(&s.active, 1)
			defer atomic.AddInt32(&s.active, -1)
			s.uploadHandler(w, r)
			return
		}
		atomic.AddInt32(&s.active, 1)
		defer atomic.AddInt32(&s.active, -1)
		rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/"), "/")
		rest = strings.TrimPrefix(rest, s.token)
		rest = strings.TrimPrefix(rest, "/")
		switch {
		case rest == "":
			if s.root != "" {
				s.serveIndex(w, r)
				return
			}
			s.serveSingle(w, r)
		case rest == s.name && s.root == "":
			s.serveSingle(w, r)
		case rest == "files.tar" && s.root != "":
			src := s.tarSrc.clone()
			defer src.Close()
			s.serve(w, r, s.layout.base+".tar", src, s.layout.total, s.layout.mtime)
		case s.root != "" && !strings.HasSuffix(rest, "/"):
			i, ok := s.layout.lookup(path.Clean("/" + rest)[1:])
			if !ok {
				if rest == s.layout.base+".tar" {
					// Same archive under the directory's own name, so wget
					// (which names files after the URL) saves "<dir>.tar".
					src := s.tarSrc.clone()
					defer src.Close()
					s.serve(w, r, rest, src, s.layout.total, s.layout.mtime)
					return
				}
				s.notFound(w)
				return
			}
			te := s.layout.entries[i]
			if te.dir || te.dataSize <= 0 {
				s.notFound(w)
				return
			}
			src := s.tarSrc.clone()
			defer src.Close()
			s.serve(w, r, path.Base(te.path), io.NewSectionReader(src, te.dataOff, te.dataSize), te.dataSize, s.fileModTime(te.path))
		default:
			s.notFound(w)
		}
	})
}

func (s *webServer) serveSingle(w http.ResponseWriter, r *http.Request) {
	mt := s.layout.mtime
	if fi, err := os.Stat(s.srcPath); err == nil {
		mt = fi.ModTime()
	}
	f, err := os.Open(s.srcPath)
	if err != nil {
		s.notFound(w)
		return
	}
	defer f.Close()
	s.serve(w, r, s.name, f, s.srcSize, mt)
}

func (s *webServer) fileModTime(rel string) time.Time {
	if fi, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(rel))); err == nil {
		return fi.ModTime()
	}
	return s.layout.mtime
}

func (s *webServer) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := "/" + s.token + "/"
	var b bytes.Buffer
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>litedrop: ")
	b.WriteString(html.EscapeString(s.layout.base))
	b.WriteString("</title>")
	b.WriteString("<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:64rem;padding:0 1rem}")
	b.WriteString("h1{font-size:1.15rem}a{text-decoration:none}td{padding:.15rem .7rem .15rem 0;white-space:pre}")
	b.WriteString("</style></head><body>")
	fmt.Fprintf(&b, "<h1>litedrop &mdash; %s</h1>", html.EscapeString(s.layout.base))
	fmt.Fprintf(&b, "<p><a href=\"%s%s\"><b>%s.tar</b></a> &mdash; %s, %d entries (one archive, resumable)</p>",
		base, webEscapePath(s.layout.base+".tar"), html.EscapeString(s.layout.base), humanBytes(s.layout.total), len(s.files))
	// Link the archive under the directory's own name: wget names the saved file
	// after the last URL segment, so "files.tar" would be a poor filename.
	b.WriteString("<table>")
	for _, e := range s.files {
		if e.Dir {
			fmt.Fprintf(&b, "<tr><td>%s/</td><td></td></tr>", html.EscapeString(e.Path))
			continue
		}
		fmt.Fprintf(&b, "<tr><td><a href=\"%s%s\">%s</a></td><td align=\"right\">%s</td></tr>",
			base, webEscapePath(e.Path), html.EscapeString(e.Path), humanBytes(e.Size))
	}
	b.WriteString("</table></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeContent(w, r, "index.html", s.layout.mtime, bytes.NewReader(b.Bytes()))
	s.noteActivity(int64(b.Len()))
}

// start binds the listener and serves in the background.
// serveOn runs HTTP on an already-bound listener. The socket is bound at
// startup, long before the manifest exists, so the web port's gateway mapping
// overlaps the transfer port's NAT setup instead of running after it.
func (s *webServer) serveOn(ln net.Listener) {
	s.ln = ln
	s.httpSrv = &http.Server{Handler: s.handler()}
	go s.httpSrv.Serve(ln)
}

// port is the bound TCP port (useful when -web 0 asked for an ephemeral one).
func (s *webServer) port() int {
	if s.ln == nil {
		return 0
	}
	if ta, ok := s.ln.Addr().(*net.TCPAddr); ok {
		return ta.Port
	}
	return 0
}

// stop shuts the server down and releases its port mappings.
func (s *webServer) stop() {
	if s.httpSrv != nil {
		s.httpSrv.Close()
		s.httpSrv = nil
	}
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
	}
	if s.release != nil {
		s.release()
		s.release = nil
	}
	if s.tarSrc != nil {
		s.tarSrc.Close()
	}
}

func guessContentType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".log", ".md", ".csv", ".ini", ".cfg":
		return "text/plain; charset=utf-8"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".json":
		return "application/json"
	case ".tar":
		return "application/x-tar"
	case ".zip":
		return "application/zip"
	case ".gz", ".tgz":
		return "application/gzip"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	case ".mp3":
		return "audio/mpeg"
	case ".mp4":
		return "video/mp4"
	}
	return "application/octet-stream"
}

// webASCIIName is the filename= fallback: a basename with only safe ASCII
// characters (everything else becomes "_"), so a Cyrillic name still keeps
// its extension for tools that ignore the filename*= form. Source names here
// are raw (dir manifest) or already percent-encoded by the browser, so there
// is nothing to decode.
func webASCIIName(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ' ' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// webEscapePath percent-encodes everything outside the unreserved set, so
// spaces and non-ASCII names survive the trip into a URL.
func webEscapePath(p string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '/' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// requestedBytes estimates what a request asked for, for idle tracking only.
func requestedBytes(r *http.Request, size int64) int64 {
	lo, hi, ok := parseByteRange(r.Header.Get("Range"), size)
	if !ok {
		return size
	}
	return hi - lo + 1
}

func parseByteRange(rng string, size int64) (int64, int64, bool) {
	if size <= 0 || !strings.HasPrefix(rng, "bytes=") {
		return 0, 0, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(rng, "bytes="))
	if i := strings.IndexByte(spec, ','); i >= 0 {
		spec = strings.TrimSpace(spec[:i])
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, 0, false
	}
	loStr, hiStr := strings.TrimSpace(spec[:dash]), strings.TrimSpace(spec[dash+1:])
	if loStr == "" {
		n, err := strconv.ParseInt(hiStr, 10, 64)
		if err != nil || n <= 0 || n > size {
			return 0, 0, false
		}
		return size - n, size - 1, true
	}
	lo, err := strconv.ParseInt(loStr, 10, 64)
	if err != nil || lo < 0 || lo >= size {
		return 0, 0, false
	}
	hi := size - 1
	if hiStr != "" {
		h, err := strconv.ParseInt(hiStr, 10, 64)
		if err != nil || h < lo {
			return 0, 0, false
		}
		if h < hi {
			hi = h
		}
	}
	return lo, hi, true
}

// webCapabilitySegment is the URL segment that guards the server. It reuses
// the short token when one was generated (one secret to read or scan, and the
// URL works even if the Nostr publish failed); otherwise it is random.
func webCapabilitySegment(shortToken string) (string, error) {
	if t := strings.TrimSpace(shortToken); t != "" {
		return t, nil
	}
	rnd, err := randomShortTokenChars(shortTokenGroupSize * shortTokenGroups)
	if err != nil {
		return "", err
	}
	return groupToken(rnd, shortTokenGroupSize), nil
}

// buildWebServer assembles the payload for srcPath. The caller binds the
// listener separately (see webServer.serveOn); any failure means "no web",
// which must never break or delay the real transfer path.
func buildWebServer(srcPath string, src *dirSource, fm FileMeta, shortToken string, activity func(int64)) (*webServer, error) {
	seg, err := webCapabilitySegment(shortToken)
	if err != nil {
		return nil, err
	}
	ws := &webServer{token: seg, activityCB: activity, name: fm.Name}
	if src != nil {
		layout, err := buildTarLayout(src.dirFiles)
		if err != nil {
			return nil, err
		}
		ws.root = src.root
		ws.files = src.man
		ws.layout = layout
		ws.tarSrc = newTarSource(src.dirFiles, layout)
		return ws, nil
	}
	fi, err := os.Stat(srcPath)
	if err != nil {
		return nil, err
	}
	ws.srcPath = srcPath
	ws.srcSize = fm.Size
	ws.layout = &tarLayout{mtime: fi.ModTime(), base: sanitizeWebName(fm.Name)}
	return ws, nil
}

// webLink is one printable URL for the HTTP fallback.
type webLink struct {
	URL  string
	Note string
}

// webLinks lists the URLs to print: outward-mapped addresses first, then every
// LAN address. Reachability is never probed — CGNAT and hairpin NAT make a
// self-probe meaningless. The link is only the capability segment, so a code
// meant to be dictated over the phone can be typed as-is; the payload name
// travels in Content-Disposition (printWebBlock warns wget/curl about it).
func webLinks(port int, token string, maps []portMapping) []webLink {
	if port <= 0 {
		return nil
	}
	var out []webLink
	seen := make(map[string]bool)
	add := func(host, note string) {
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, webLink{URL: fmt.Sprintf("http://%s:%d/%s/", host, port, token), Note: note})
	}
	// External mappings first (they are what the QR encodes), then the LAN
	// addresses so a same-network machine can use the fast path.
	for _, m := range maps {
		host, _, err := net.SplitHostPort(m.Addr)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
			continue
		}
		add(host, m.Via)
	}
	for _, ip := range localIPv4Addrs() {
		add(ip, "lan")
	}
	return out
}

// splitLinks prints every external link and one primary LAN link; the rest of
// the LAN addresses (VPN, virtual adapters) collapse into a count unless debug
// asks for all of them.
func splitLinks(links []webLink, debug bool) (shown []webLink, hidden int) {
	lanShown := false
	for _, l := range links {
		if l.Note == "lan" {
			if debug || !lanShown {
				shown = append(shown, l)
				lanShown = true
			} else {
				hidden++
			}
			continue
		}
		shown = append(shown, l)
	}
	return shown, hidden
}

// printWebBlock prints the plain-HTTP fallback links next to the tokens. It is
// called while nothing else is drawing, so plain fmt writes are safe here.
func printWebBlock(ws *webServer, links []webLink, debug bool) {
	if ws == nil || len(links) == 0 {
		return
	}
	fmt.Println("\n" + cyan("-- or receive in a browser / wget / curl --------------------"))
	shown, hidden := splitLinks(links, debug)
	for _, l := range shown {
		fmt.Printf("  %s  %s\n", dim(fmt.Sprintf("%-7s", l.Note)), green(l.URL))
	}
	if hidden > 0 {
		fmt.Printf("  %s\n", dim(fmt.Sprintf("+%d more lan addresses (use -debug to list)", hidden)))
	}
	target := links[0].URL
	if ws.root != "" {
		// The bare links above open the file listing; wget/curl need the
		// archive URL, repeated under the directory's own name so wget saves
		// it as "<dir>.tar" instead of "files.tar".
		target += webEscapePath(ws.layout.base + ".tar")
		fmt.Printf("  %s  %s\n", dim(fmt.Sprintf("%-7s", "tree")), green(target))
	}
	// The links carry only the capability code, so wget/curl (which name the
	// saved file after the URL) need the flag that reads our Content-Disposition;
	// a browser does that on its own.
	fmt.Printf("  wget -c --content-disposition \"%s\"\n", target)
	fmt.Printf("  curl -OJ \"%s\"\n", target)
	// Plain HTTP with no password: the capability path is the only protection.
	fmt.Println("  " + yellow("plain http, no password: anyone with a link above can download"))

	// The first link is the best one (external when a port got mapped).
	if qrText, err := renderTokenQR(links[0].URL); err == nil {
		fmt.Println("\n  " + dim("QR (best web link):"))
		fmt.Print(qr(qrText))
	}
}
