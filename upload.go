package main

// Upload mode (-upload): a small HTTP server whose page lets a browser pick
// files and POST them into the out directory. No token pairing, no encryption:
// the capability segment in the URL is the only gate, exactly like the plain
// HTTP download fallback. Files are streamed to a temp file in the out dir and
// renamed into place, so a broken upload never leaves a partial file under its
// real name. Like every handler here, nothing may print to the console: a
// Windows QuickEdit click blocks console writes and would stall the upload;
// only the wait loop in uploadCmd draws lines.

import (
	"bufio"
	"bytes"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// uploadedFile is one saved upload reported by the wait loop and the final
// summary.
type uploadedFile struct {
	name string
	size int64
}

// list returns the saved uploads sorted by name.
func (us *uploadState) list() []uploadedFile {
	us.mu.Lock()
	defer us.mu.Unlock()
	out := make([]uploadedFile, 0, len(us.saved))
	for n, sz := range us.saved {
		out = append(out, uploadedFile{n, sz})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// setUploading marks a POST body as in flight, so the idle timer and the
// wait loop can tell an active upload from an idle server.
func (us *uploadState) setUploading(v bool) {
	us.mu.Lock()
	defer us.mu.Unlock()
	us.upload = v
}

func (us *uploadState) uploading() bool {
	us.mu.Lock()
	defer us.mu.Unlock()
	return us.upload
}

// uploadHandler serves the upload form on GET/HEAD and stores the files of a
// multipart POST.
func (s *webServer) uploadHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// Post target = the URL the browser actually opened, so reverse
		// proxies and extra path segments don't matter. curl/wget send
		// Accept: */* and get the plain-text hint instead of the HTML form.
		name, body := "upload.html", ""
		if acceptsHTML(r) {
			body = fmt.Sprintf(uploadFormHTML, version, html.EscapeString(r.URL.Path), html.EscapeString(uploadLink(r)))
		} else {
			name, body = "upload.txt", fmt.Sprintf(uploadTextGET, version, uploadLink(r))
		}
		http.ServeContent(w, r, name, time.Time{}, strings.NewReader(body))
		s.noteActivity(int64(len(body)))
	case http.MethodPost:
		s.handleUploadPost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleUploadPost streams each file part of a multipart POST into the out
// directory. Content-Length is published as uploadTotal so the wait loop's
// status line can show progress; the multipart framing makes it a small
// over-estimate, which is fine for a progress bar.
func (s *webServer) handleUploadPost(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 0 {
		atomic.StoreInt64(&s.uploadTotal, r.ContentLength)
	}
	s.upload.setUploading(true)
	var wroteAll int64
	defer func() {
		s.upload.setUploading(false)
		atomic.StoreInt64(&s.uploadTotal, 0)
		// Release this POST's contribution to the live counter, like the
		// download path does in serve(), so statusLine goes quiet at the end.
		if wroteAll > 0 {
			atomic.AddInt64(&s.live, -wroteAll)
		}
	}()

	mr, err := r.MultipartReader() // streaming: files are never buffered whole in RAM
	if err != nil {
		http.Error(w, "expected a multipart/form-data upload", http.StatusBadRequest)
		return
	}

	type result struct {
		name string
		size int64
		err  error
	}
	var results []result
	var total int64
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			results = append(results, result{err: perr})
			break
		}
		name := ""
		if part.FormName() == "file" {
			name = uploadFormName(part.FileName())
		}
		if name == "" {
			io.Copy(io.Discard, part) // drain to keep keep-alive usable
			continue
		}
		n, serr := s.saveUpload(name, part)
		results = append(results, result{name: name, size: n, err: serr})
		wroteAll += n
		if serr == nil {
			s.upload.save(name, n)
			total += n
		}
	}

	var b bytes.Buffer
	link := uploadLink(r)
	plain := !acceptsHTML(r)
	if plain {
		fmt.Fprintf(&b, "litedrop v%s \u2014 upload\n", version)
	} else {
		b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>litedrop upload</title>")
		b.WriteString("<style>" + uploadCSS + "</style></head><body>")
		b.WriteString(fmt.Sprintf("<h1>litedrop v%s &mdash; upload</h1>\n<p class=\"rule\">=======================================</p>\n<pre>\n", version))
	}
	savedCount := 0
	for _, res := range results {
		switch {
		case res.err != nil && plain:
			fmt.Fprintf(&b, "  ERR %s: %s\n", res.name, res.err)
		case res.err != nil:
			fmt.Fprintf(&b, "<span class=\"err\">  ERR %s: %s</span>\n", html.EscapeString(res.name), html.EscapeString(res.err.Error()))
		case plain:
			fmt.Fprintf(&b, "  ok  %s  %s\n", res.name, humanBytes(res.size))
		default:
			fmt.Fprintf(&b, "  ok  %-40s %s\n", html.EscapeString(res.name), humanBytes(res.size))
		}
		if res.err == nil {
			savedCount++
		}
	}
	if savedCount == 0 && len(results) == 0 {
		b.WriteString("  no file selected\n")
	}
	if plain {
		fmt.Fprintf(&b, "\nupload more: curl -# -F \"file=@NAME\" \"%s\"\n", link)
	} else {
		b.WriteString("</pre>\n<p><a href=\"\">&gt; upload more</a></p></body></html>")
	}
	if savedCount == 0 {
		w.WriteHeader(http.StatusBadRequest)
	}
	if plain {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.Write(b.Bytes())
	s.noteActivity(total)
}

// uploadLink rebuilds the URL the client opened (plain HTTP only).
// shortcut: no https/X-Forwarded-Proto handling; add it if litedrop
// ever serves or fronts https uploads.
func uploadLink(r *http.Request) string {
	return "http://" + r.Host + r.URL.Path
}

// acceptsHTML separates browsers from curl/wget: the latter default to
// Accept: */* and get plain-text pages instead of the HTML ones.
func acceptsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// saveUpload writes one file part to a temp file inside the out directory and
// renames it into place. It must never land outside outDir: uploadFormName
// already stripped path separators, so Join stays inside the tree.
func (s *webServer) saveUpload(name string, src io.Reader) (int64, error) {
	tmp, err := os.CreateTemp(s.outDir, ".litedrop-upload-*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename below succeeded
	cw := &countingUploadReader{r: src, s: s}
	n, err := io.Copy(tmp, cw)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err // partial upload: temp is removed by the defer
	}
	if err := os.Rename(tmpName, filepath.Join(s.outDir, name)); err != nil {
		return n, err
	}
	return n, nil
}

// countingUploadReader adds the bytes it has read to the server's live
// counter, so the status line shows upload progress while the body streams.
type countingUploadReader struct {
	r io.Reader
	s *webServer
}

func (c *countingUploadReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		atomic.AddInt64(&c.s.live, int64(n))
	}
	return n, err
}

// printUploadBlock prints the upload links (and a QR for the best one). It is
// called while nothing else is drawing, so plain fmt writes are safe here.
func printUploadBlock(links []webLink, debug bool) {
	if len(links) == 0 {
		return
	}
	shown, hidden := splitLinks(links, debug)
	for _, l := range shown {
		fmt.Printf("  %s  %s\n", dim(fmt.Sprintf("%-7s", l.Note)), green(l.URL))
	}
	if hidden > 0 {
		fmt.Printf("  %s\n", dim(fmt.Sprintf("+%d more lan addresses (use -debug to list)", hidden)))
	}
	fmt.Printf("  %s  %s\n", dim(fmt.Sprintf("%-7s", "curl")), dim(fmt.Sprintf("curl -# -F \"file=@NAME\" \"%s\"", links[0].URL)))
	fmt.Println("  " + yellow("plain http, no password: anyone with a link above can upload files here"))
	if qrText, err := renderTokenQR(links[0].URL); err == nil {
		fmt.Println("\n  " + dim("QR (best link):"))
		fmt.Print(qr(qrText))
	}
}

// mappingResult carries the gateway mappings for the upload port once the
// (possibly slow) discovery round-trips have finished.
type mappingResult struct {
	maps []portMapping
	rel  func()
}

// uploadCmd runs the upload-server workflow: bind a port, open gateway
// mappings when possible, serve the form, and wait for POSTs.
func uploadCmd(opts UploadOptions) {
	dir := strings.TrimSpace(opts.OutPath)
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			log.Fatalf("getwd: %v", err)
		}
		dir = wd
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("out: %v", err)
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}

	seg, err := webCapabilitySegment("")
	if err != nil {
		log.Fatalf("capability code: %v", err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", opts.Port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ws := &webServer{token: seg, upload: newUploadState(), outDir: dir}
	var activityMu sync.Mutex
	lastActivity := time.Now()
	ws.activityCB = func(int64) {
		activityMu.Lock()
		defer activityMu.Unlock()
		lastActivity = time.Now()
	}
	ws.serveOn(ln)

	fmt.Printf("%s  %s  %s  %s  %s\n\n", bold("litedrop "+version), dim("|"), cyan("upload"), dim("->"), bold(dir))
	fmt.Printf("  %s  %s\n", dim(fmt.Sprintf("%-7s", "local")), green(fmt.Sprintf("http://127.0.0.1:%d/%s/", port, seg)))

	// Gateway mapping can take ~13s when no gateway answers (NAT-PMP timeout +
	// UPnP scan); run it in the background with a spinner so the server is
	// usable and its local link is printed right away.
	firewallWarn := ensureFirewallRule(opts.Debug)
	mapsCh := make(chan mappingResult, 1)
	go func() {
		m, rel := discoverPortMappings(port, opts.Debug, opts.NoNAT)
		mapsCh <- mappingResult{maps: m, rel: rel}
	}()
	var rel func()
	spinStop := startSpinner("gateway mapping", nil)
	res := <-mapsCh
	if spinStop != nil {
		spinStop()
	}
	rel = res.rel
	if rel != nil {
		defer rel()
	}

	if links := webLinks(port, ws.token, res.maps); len(links) > 0 {
		printUploadBlock(links, opts.Debug)
	} else {
		fmt.Println("  " + dim("(no external mapping found: use the local link shown above)"))
	}
	printFirewallWarning(firewallWarn)
	hint := "Ctrl+C exits"
	if opts.IdleTimeout > 0 {
		hint = "Enter resets idle, Ctrl+C exits"
	}
	fmt.Printf("\n%s  %s\n", magenta("waiting for uploads..."), dim("("+hint+")"))

	// Handle Ctrl+C for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	// Enter resets the idle timer, same as in send mode.
	enterCh := make(chan struct{}, 1)
	go func() {
		r := bufio.NewReader(os.Stdin)
		for {
			_, err := r.ReadString('\n')
			if err != nil {
				return // stdin closed: idle reset unavailable, don't spin on EOF
			}
			select {
			case enterCh <- struct{}{}:
			default:
			}
		}
	}()

	hadActivity := false
	// HTTP requests are transient (a POST may fit between two 1-second polls),
	// so arming the idle countdown also uses the request counter, like the
	// sender arms on "a receiver connected".
	_, startReqs := ws.Stats()
	var countdownStart time.Time
	showingCountdown := false
	showingStatus := false
	for {
		select {
		case <-sigCh:
			printUploadSummary(ws)
			return
		case <-enterCh:
			activityMu.Lock()
			lastActivity = time.Now()
			activityMu.Unlock()
			outputMu.Lock()
			fmt.Print(clearLineStr)
			outputMu.Unlock()
			showingCountdown = false
			continue
		case <-time.After(1 * time.Second):
		}

		activityMu.Lock()
		idle := time.Since(lastActivity)
		activityMu.Unlock()
		active := ws.Active()
		if ws.upload.uploading() {
			active++
		}
		if _, reqs := ws.Stats(); active > 0 || reqs > startReqs {
			hadActivity = true
		}

		// Upload progress, drawn here (once a second), never from a handler
		// (a console QuickEdit click would stall the write, like everywhere
		// else in this program).
		if st := ws.statusLine(time.Now()); st != "" {
			outputMu.Lock()
			fmt.Print("\r" + padRight(st, 80))
			outputMu.Unlock()
			showingStatus = true
		} else if showingStatus {
			saved, files := uploadTotals(ws)
			outputMu.Lock()
			fmt.Print(clearLineStr)
			fmt.Printf("uploads: %d file(s), %s saved\n", files, humanBytes(saved))
			outputMu.Unlock()
			showingStatus = false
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
				printUploadSummary(ws)
				return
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
}

// uploadTotals returns the saved byte total and file count without printing.
func uploadTotals(ws *webServer) (int64, int) {
	ws.upload.mu.Lock()
	defer ws.upload.mu.Unlock()
	var sum int64
	for _, sz := range ws.upload.saved {
		sum += sz
	}
	return sum, len(ws.upload.saved)
}

// printUploadSummary lists what was saved, called once at exit while nothing
// else is drawing.
func printUploadSummary(ws *webServer) {
	files := ws.upload.list()
	fmt.Println()
	if len(files) == 0 {
		fmt.Println("no files were uploaded")
		return
	}
	plural := "s"
	if len(files) == 1 {
		plural = ""
	}
	fmt.Printf("uploaded file%s:\n", plural)
	for _, f := range files {
		fmt.Printf("  %s   %s\n", f.name, humanBytes(f.size))
	}
}
