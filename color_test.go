package main

import "testing"

func TestColorAllowed(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{}, true},
		{map[string]string{"NO_COLOR": "1"}, false},
		{map[string]string{"TERM": "dumb"}, false},
	} {
		if got := colorAllowed(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("colorAllowed(%v) = %v, want %v", tc.env, got, tc.want)
		}
	}
}

func TestANSIPadding(t *testing.T) {
	old := colorEnabled
	colorEnabled = true
	defer func() { colorEnabled = old }()

	line := cyan("[http]") + " 10.0 MiB"
	if got, want := visibleLen(line), len("[http] 10.0 MiB"); got != want {
		t.Fatalf("visibleLen = %d, want %d", got, want)
	}
	if got := padRight(line, 30); visibleLen(got) != 30 {
		t.Fatalf("padded width = %d, want 30", visibleLen(got))
	}
}
