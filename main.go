package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// outputMu coordinates \r-based status lines (spinner, progress bar, idle countdown)
// with log output so they don't visually interfere in the terminal.
var outputMu sync.Mutex

// clearLine overwrites the current terminal line with spaces.
const clearLineStr = "\r" + "                                                                                                                        " + "\r"

// stdoutIsTerminal reports whether stdout is a character device (interactive
// terminal) rather than a redirected file or pipe.
var stdoutIsTerminal = func() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

// syncLogWriter clears any \r status line before writing log output to stdout,
// so debug log lines don't get appended to spinner/progress bar lines. When
// stdout is redirected there is no status line to clear, so write as-is.
type syncLogWriter struct{}

func (syncLogWriter) Write(p []byte) (n int, err error) {
	outputMu.Lock()
	defer outputMu.Unlock()
	if stdoutIsTerminal {
		os.Stdout.WriteString("\r" + strings.Repeat(" ", 120) + "\r")
	}
	return os.Stdout.Write(p)
}

type FileMeta struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	IsDir  bool   `json:"is_dir,omitempty"`
}

type Session struct {
	Addr        string
	AltAddrs    []string
	Relay       string
	File        FileMeta
	Ts          int64
	NostrPubKey string
	STDeviceID  string
	STRelays    []string
}

type SendOptions struct {
	Path        string
	Port        int
	Relay       string
	Debug       bool
	NoNAT       bool
	IdleTimeout int
	All         bool // whole drive: include Hidden+System entries in its root
	WebPort     int  // plain-HTTP fallback port; 0 = auto
	NoWeb       bool // disable the plain-HTTP fallback entirely
}

type RecvOptions struct {
	Token   string
	OutPath string
	Mode    string // "" = auto (direct → reverse → relay)
	Debug   bool
}

type UploadOptions struct {
	OutPath     string // save directory; "" = launch directory
	Port        int    // web listen port; 0 = auto
	Debug       bool
	NoNAT       bool
	IdleTimeout int
}

type acceptedConn struct {
	conn   net.Conn
	reader *bufio.Reader
	source string
	cancel func()
}

const (
	relayEnvVar = "LITEDROP_RELAYS"

	// 0x03: per-connection salt in secureConn key derivation.
	// 0x04: tokens carry an all-zero SHA-256 placeholder resolved in-band via
	// the HASH command; an older receiver would download and then fail
	// verification against the zero hash, so reject the pairing cleanly.
	// 0x05: directories are sent raw as a manifest-described virtual
	// concatenation (MANIFEST command) instead of a tar.gz stream.
	// 0x06: connections authenticate with a hash of the token (authLine), not
	// the token itself, which carries the session key; short-token keys are
	// stretched with scrypt.
	tokenVersion = 0x06

	sessionKeyLen       = 32
	tokenNonceLen       = 24
	shortTokenDigits    = "0123456789"
	shortTokenLetters   = "ABCDEFGHJKMNPQRSTVWXYZ"
	shortTokenDigitPct  = 78
	shortTokenGroupSize = 5
	shortTokenGroups    = 4
	shortTokenIDChars   = 8
	shortTokenKeyChars  = shortTokenGroupSize*shortTokenGroups - shortTokenIDChars
)

var defaultRelays = []string{}

func autoSelectRelay(candidates []string) string {
	for _, r := range candidates {
		conn, err := dialTimeoutFallback("tcp", r, 500*time.Millisecond)
		if err != nil {
			continue
		}
		conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = fmt.Fprintf(conn, "PING\n")
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		br := bufio.NewReader(conn)
		resp, err := br.ReadString('\n')
		conn.Close()
		if err == nil && strings.HasPrefix(resp, "PONG") {
			return r
		}
	}
	return ""
}

const version = "0.7.4"

func main() {
	installFallbackDNS()
	if len(os.Args) > 1 && os.Args[1] == "relay" {
		relayCmd(os.Args[2:])
		return
	}

	flag.Usage = func() {
		w := flag.CommandLine.Output()
		fmt.Fprintf(w, "litedrop v%s\n\n", version)
		fmt.Fprintf(w, "usage: litedrop -send <path> [flags]\n")
		fmt.Fprintf(w, "       litedrop -recv <token> [flags]\n")
		fmt.Fprintf(w, "       litedrop -upload [flags]\n\n")
		fmt.Fprintf(w, "flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(w, "\nexamples:\n")
		fmt.Fprintf(w, "  litedrop -send photo.jpg\n")
		fmt.Fprintf(w, "  litedrop -send ./mydir\n")
		fmt.Fprintf(w, "  litedrop -send d:\\   (whole drive; -all to include hidden system files)\n")
		fmt.Fprintf(w, "  litedrop -recv LONG_TOKEN\n")
		fmt.Fprintf(w, "  litedrop -recv SHORT_TOKEN\n")
		fmt.Fprintf(w, "  litedrop -recv SHORT_TOKEN -out downloads/\n")
		fmt.Fprintf(w, "  litedrop -upload                    (web upload form; saves to launch dir)\n")
		fmt.Fprintf(w, "  litedrop -upload -out downloads/    (save to downloads/)\n")
		fmt.Fprintf(w, "\nplain-HTTP fallback (printed automatically when a port is mapped):\n")
		fmt.Fprintf(w, "  litedrop -send ./mydir -web 8080      (fixed web port)\n")
		fmt.Fprintf(w, "  litedrop -send ./mydir -no-web        (disable it)\n")
		fmt.Fprintf(w, "  wget -c --content-disposition http://HOST:PORT/SHORT_TOKEN/\n")
		fmt.Fprintf(w, "\nrelay server:\n")
		fmt.Fprintf(w, "  litedrop relay serve [addr]\n")
	}

	sendPath := flag.String("send", "", "path to file or directory to send")
	recvToken := flag.String("recv", "", "token produced by sender to receive a file")
	upload := flag.Bool("upload", false, "start an upload server: a browser with a link can upload a file")
	port := flag.Int("port", 0, "port to listen on (send/upload mode only; 0 = auto)")
	relayFlag := flag.String("relay", "", "relay server address or comma-separated list (send mode only)")
	outPath := flag.String("out", "", "output path or directory (recv/upload mode only)")
	noNAT := flag.Bool("no-nat", false, "disable PCP/NAT-PMP/UPnP port mapping (send/upload mode only; for testing)")
	idleTimeout := flag.Int("idle", 0, "idle timeout in seconds before exit; 0 = never (send/upload mode only)")
	modeFlag := flag.String("mode", "auto", "connection mode: auto, direct, reverse or relay (recv mode only)")
	allFlag := flag.Bool("all", false, "when sending a whole drive, also send hidden system files/folders in its root (send mode only)")
	webPort := flag.Int("web", 0, "plain-HTTP fallback port for browsers/wget (send mode only; 0 = auto)")
	noWeb := flag.Bool("no-web", false, "do not start the plain-HTTP fallback (send mode only)")
	debug := flag.Bool("debug", false, "enable verbose diagnostics")
	flag.Parse()

	if !*debug {
		log.SetFlags(0)
	}
	log.SetOutput(syncLogWriter{})

	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}

	sendSet := strings.TrimSpace(*sendPath) != ""
	recvSet := strings.TrimSpace(*recvToken) != ""
	uploadSet := *upload
	// Exactly one mode must be set. (A == B == C parses as (A == B) == C in Go,
	// which silently passes when two of the three flags are set, so count.)
	nModes := 0
	if sendSet {
		nModes++
	}
	if recvSet {
		nModes++
	}
	if uploadSet {
		nModes++
	}
	if nModes != 1 {
		fmt.Println("error: specify exactly one of -send, -recv or -upload")
		flag.Usage()
		os.Exit(2)
	}

	recvMode := strings.ToLower(strings.TrimSpace(*modeFlag))
	switch recvMode {
	case "auto":
		recvMode = ""
	case transferModeDirect, transferModeReverse, transferModeRelay:
	default:
		fmt.Println("error: -mode must be auto, direct, reverse or relay")
		os.Exit(2)
	}

	mode := "recv"
	if sendSet {
		mode = "send"
	} else if uploadSet {
		mode = "upload"
	}

	switch mode {
	case "send":
		sendCmd(SendOptions{
			Path:        strings.TrimSpace(*sendPath),
			Port:        *port,
			Relay:       *relayFlag,
			Debug:       *debug,
			NoNAT:       *noNAT,
			IdleTimeout: *idleTimeout,
			All:         *allFlag,
			WebPort:     *webPort,
			NoWeb:       *noWeb,
		})
	case "recv":
		recvCmd(RecvOptions{
			Token:   strings.TrimSpace(*recvToken),
			OutPath: *outPath,
			Mode:    recvMode,
			Debug:   *debug,
		})
	case "upload":
		uploadCmd(UploadOptions{
			OutPath:     *outPath,
			Port:        *port,
			Debug:       *debug,
			NoNAT:       *noNAT,
			IdleTimeout: *idleTimeout,
		})
	}
}
