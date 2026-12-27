package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCloseWithTimeout(t *testing.T) {
	t.Run("completes", func(t *testing.T) {
		closed := false
		if err := closeWithTimeout(func() { closed = true }, time.Second); err != nil {
			t.Fatal(err)
		}
		if !closed {
			t.Fatal("close function did not run")
		}
	})
	t.Run("times out", func(t *testing.T) {
		release := make(chan struct{})
		done := make(chan struct{})
		defer func() {
			close(release)
			<-done
		}()
		if err := closeWithTimeout(func() {
			defer close(done)
			<-release
		}, 10*time.Millisecond); err == nil {
			t.Fatal("expected shutdown timeout")
		}
	})
}

func TestReadConfigFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.conf")
	link := filepath.Join(dir, "linked.conf")
	if err := os.WriteFile(target, []byte("config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := readConfigFile(link); err == nil {
		t.Fatal("expected symlink config path to be rejected")
	}
}

func TestReadConfigFileRejectsOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.conf")
	if err := os.WriteFile(path, make([]byte, maxConfigSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigFile(path); err == nil {
		t.Fatal("expected oversized config to be rejected")
	}
}

func TestReadConfigFileReadsRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "valid.conf")
	want := []byte("[Interface]\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zero(got)
	if string(got) != string(want) {
		t.Fatalf("read config mismatch: got %q", got)
	}
}
