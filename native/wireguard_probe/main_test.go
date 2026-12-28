package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLauncherCapturesOutput(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("launcher host test requires Linux")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("C compiler unavailable")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "probe.log")
	if err := os.Mkdir(filepath.Join(dir, "ps5"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"ps5/kernel.h": "static unsigned kernel_get_fw_version(void) { return 0; }\n",
		"report.h": fmt.Sprintf(`#define LAUNCHER_LOG %q
void report_log(const char *, ...);
`, logPath),
		"main.c": `#include <stdio.h>
#include <stddef.h>
int report_capture_output(void);
void report_begin(void);
int sceKernelSendNotificationRequest(int a, void *b, size_t c, int d) { return 0; }
int main(void) {
  if (report_capture_output()) return 1;
  report_begin();
  puts("stdout marker");
  fflush(stdout);
  fprintf(stderr, "stderr marker\n");
  return 0;
}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(dir, "report-test")
	cmd := exec.Command(cc, "-I"+dir, "-DPROBE_LOG_DIR="+fmt.Sprintf("%q", dir),
		"-o", binary, "launcher/report.c", filepath.Join(dir, "main.c"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile launcher report test: %v\n%s", err, output)
	}
	if output, err := exec.Command(binary).CombinedOutput(); err != nil || len(output) != 0 {
		t.Fatalf("launcher output not redirected: err=%v output=%s", err, output)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"launcher: starting", "stdout marker", "stderr marker"} {
		if !strings.Contains(string(log), marker) {
			t.Errorf("log missing %q", marker)
		}
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, logPath); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(binary).Run(); err == nil {
		t.Fatal("expected a symlink log path to be rejected")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "unchanged" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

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
