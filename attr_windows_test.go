package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestBuildManifestSkipsRootSystemHidden(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"sys.bin", "a/sys.bin", "data.txt"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"sys.bin", "a/sys.bin"} {
		name, _ := syscall.UTF16PtrFromString(filepath.Join(root, filepath.FromSlash(p)))
		if err := syscall.SetFileAttributes(name, syscall.FILE_ATTRIBUTE_HIDDEN|syscall.FILE_ATTRIBUTE_SYSTEM); err != nil {
			t.Fatal(err)
		}
	}
	paths := func(skip bool) map[string]bool {
		man, _, err := buildManifest(root, skip)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, e := range man {
			m[e.Path] = true
		}
		return m
	}
	if got := paths(true); got["sys.bin"] || !got["a/sys.bin"] || !got["data.txt"] {
		t.Fatalf("skipSystem=true: %v", got)
	}
	if got := paths(false); !got["sys.bin"] || !got["a/sys.bin"] || !got["data.txt"] {
		t.Fatalf("skipSystem=false: %v", got)
	}
}
