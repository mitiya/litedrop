package main

import (
	"fmt"
	"os"
	"strings"
)

// ANSI colors are used only on a real console that processes escape
// sequences; redirected output, NO_COLOR and TERM=dumb stay plain.
var colorEnabled = colorAllowed(os.Getenv) && enableVT(os.Stdout)

func colorAllowed(getenv func(string) string) bool {
	return getenv("NO_COLOR") == "" && getenv("TERM") != "dumb"
}

// rgb uses 24-bit colors from the mockup palette; standard bright ANSI
// colors look harsh on a dark console.
func rgb(r, g, b int, s string) string {
	if !colorEnabled || s == "" {
		return s
	}
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm%s\x1b[0m", r, g, b, s)
}

func bold(s string) string {
	if !colorEnabled || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

func cyan(s string) string    { return rgb(124, 199, 214, s) } // #7cc7d6
func green(s string) string   { return rgb(159, 208, 139, s) } // #9fd08b
func yellow(s string) string  { return rgb(216, 194, 122, s) } // #d8c27a
func magenta(s string) string { return rgb(199, 155, 216, s) } // #c79bd8
func dim(s string) string     { return rgb(127, 140, 132, s) } // #7f8c84
func qr(s string) string      { return rgb(159, 181, 154, s) } // #9fb59a

// visibleLen counts printed characters, ignoring ANSI color sequences.
func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] == ';' || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			if j < len(s) && s[j] == 'm' {
				i = j + 1
				continue
			}
		}
		n++
		i++
	}
	return n
}

func padRight(s string, width int) string {
	if n := width - visibleLen(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}
