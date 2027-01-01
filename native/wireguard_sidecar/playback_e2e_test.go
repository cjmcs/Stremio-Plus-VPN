package main

// Native VLC playback through the production WireGuard sidecar.
//
// tests/run_playback_wireguard_tests.py builds tests/test_playback_wireguard.cpp
// against the host application and the controlled host VLC registry, then runs
// this test. Every media server lives only inside the provider's userspace
// netstack (10.99.0.1, reached by name through tunnel DNS), so a request can
// only arrive through WireGuard; the LD_PRELOAD egress audit additionally
// refuses and records any direct socket or system DNS lookup by the player.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var playbackHosts = []string{"media.test", "cdn.test", "keys.test", "audio.test"}

type mediaRequest struct {
	Host, Path, Range, Auth, Custom string
}

type mediaServer struct {
	fixtures  string
	direct    string // loopback URL of a server that must never be contacted
	mu        sync.Mutex
	requests  []mediaRequest
	liveStart map[string]time.Time
	dashLive  dashTimeline
}

type dashTimeline struct{ timescale, duration, total int }

func (m *mediaServer) record(r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	m.requests = append(m.requests, mediaRequest{Host: host, Path: r.URL.Path, Range: r.Header.Get("Range"),
		Auth: r.Header.Get("Authorization"), Custom: r.Header.Get("X-Stremio-Test")})
}

func (m *mediaServer) snapshot() []mediaRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mediaRequest(nil), m.requests...)
}

func (m *mediaServer) count(host, prefix string) int {
	n := 0
	for _, r := range m.snapshot() {
		if (host == "" || r.Host == host) && strings.HasPrefix(r.Path, prefix) {
			n++
		}
	}
	return n
}

// liveAvailable reveals three one-second segments at the first request and
// one more every second, like a live origin.
func (m *mediaServer) liveAvailable(name string, total int) (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start, ok := m.liveStart[name]
	if !ok {
		start = time.Now().Add(-3 * time.Second)
		m.liveStart[name] = start
	}
	available := int(time.Since(start) / time.Second)
	if available > total {
		available = total
	}
	return available, start
}

func (m *mediaServer) file(w http.ResponseWriter, r *http.Request, path, contentType string) {
	data, err := os.ReadFile(filepath.Join(m.fixtures, filepath.FromSlash(path)))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	http.ServeContent(w, r, filepath.Base(path), time.Time{}, bytes.NewReader(data))
}

func (m *mediaServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.record(r)
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	path := r.URL.Path
	switch {
	case path == "/progressive.mkv" && host == "media.test":
		if r.Header.Get("X-Stremio-Test") == "" {
			http.Error(w, "add-on header missing", http.StatusForbidden)
			return
		}
		m.file(w, r, "progressive.mkv", "video/x-matroska")
	case path == "/redirect-loopback":
		http.Redirect(w, r, m.direct+"/progressive.mkv", http.StatusFound)
	case path == "/hls/start":
		http.Redirect(w, r, "https://cdn.test/hls/master.m3u8", http.StatusFound)
	case path == "/hls/master.m3u8" && host == "cdn.test":
		data, _ := os.ReadFile(filepath.Join(m.fixtures, "hls/master.m3u8"))
		text := strings.Replace(string(data), `URI="audio/index.m3u8"`,
			`URI="https://audio.test/hls/audio/index.m3u8"`, 1)
		text = strings.Replace(text, "#EXT-X-STREAM-INF:",
			"#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"Italiano\",LANGUAGE=\"ita\",DEFAULT=NO,"+
				"AUTOSELECT=YES,URI=\"subs/index.m3u8\"\n#EXT-X-STREAM-INF:SUBTITLES=\"subs\",", 1)
		w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		_, _ = w.Write([]byte(text))
	case strings.HasPrefix(path, "/hls/video/") && host == "cdn.test",
		strings.HasPrefix(path, "/hls/subs/") && host == "cdn.test",
		strings.HasPrefix(path, "/hls/audio/") && host == "audio.test":
		kind := "video/mp2t"
		if strings.HasSuffix(path, ".m3u8") {
			kind = "application/vnd.apple.mpegurl"
		} else if strings.HasSuffix(path, ".vtt") {
			kind = "text/vtt"
		}
		m.file(w, r, strings.TrimPrefix(path, "/"), kind)
	case path == "/hls/key.bin" && host == "keys.test":
		m.file(w, r, "hls/key.bin", "application/octet-stream")
	case path == "/hls/evil.m3u8":
		w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		fmt.Fprintf(w, "#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXT-X-PLAYLIST-TYPE:VOD\n"+
			"#EXTINF:1.0,\nfile:///etc/passwd\n#EXTINF:1.0,\n%s/segment.ts\n"+
			"#EXTINF:1.0,\nrtp://239.0.0.1:5004\n#EXT-X-ENDLIST\n", m.direct)
	case strings.HasPrefix(path, "/hls-live/") && strings.HasSuffix(path, "/index.m3u8"):
		// /hls-live/<session>/index.m3u8: each session has its own live clock.
		total := countFiles(filepath.Join(m.fixtures, "hls-live"), ".ts")
		available, _ := m.liveAvailable(path, total)
		first := available - 6
		if first < 0 {
			first = 0
		}
		var out strings.Builder
		fmt.Fprintf(&out, "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXT-X-MEDIA-SEQUENCE:%d\n", first)
		for i := first; i < available; i++ {
			fmt.Fprintf(&out, "#EXTINF:1.000000,\nseg%03d.ts\n", i)
		}
		if available == total {
			out.WriteString("#EXT-X-ENDLIST\n")
		}
		w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		_, _ = w.Write([]byte(out.String()))
	case strings.HasPrefix(path, "/hls-live/"):
		m.file(w, r, "hls-live/"+filepath.Base(path), "video/mp2t")
	case path == "/dash/start":
		http.Redirect(w, r, "https://cdn.test/dash/manifest.mpd", http.StatusFound)
	case path == "/dash/manifest.mpd" && host == "cdn.test":
		data, _ := os.ReadFile(filepath.Join(m.fixtures, "dash/manifest.mpd"))
		// Audio lives on another origin via an absolute BaseURL.
		text := regexp.MustCompile(`(<AdaptationSet id="1"[^>]*>)`).
			ReplaceAllString(string(data), "$1\n\t\t\t<BaseURL>https://audio.test/dash/</BaseURL>")
		text = strings.Replace(text, "\t</Period>",
			"\t\t<AdaptationSet id=\"2\" contentType=\"text\" mimeType=\"text/vtt\" lang=\"ita\">\n"+
				"\t\t\t<Representation id=\"subs\" bandwidth=\"256\"><SegmentTemplate timescale=\"1000\" "+
				"duration=\"4000\" startNumber=\"1\" media=\"subs/sub$Number$.vtt\"/></Representation>\n"+
				"\t\t</AdaptationSet>\n\t</Period>", 1)
		w.Header().Set("Content-Type", "application/dash+xml")
		_, _ = w.Write([]byte(text))
	case strings.HasPrefix(path, "/dash/") && (host == "cdn.test" || host == "audio.test"):
		kind := "video/mp4"
		if strings.HasSuffix(path, ".vtt") {
			kind = "text/vtt"
		}
		m.file(w, r, strings.TrimPrefix(path, "/"), kind)
	case strings.HasPrefix(path, "/dash-live/") && strings.HasSuffix(path, "/manifest.mpd"):
		tl := m.dashLive
		available, start := m.liveAvailable(path, tl.total)
		w.Header().Set("Content-Type", "application/dash+xml")
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" profiles="urn:mpeg:dash:profile:isoff-live:2011" type="dynamic"
	availabilityStartTime="%s" publishTime="%s" minimumUpdatePeriod="PT1S" timeShiftBufferDepth="PT30S"
	suggestedPresentationDelay="PT2S" maxSegmentDuration="PT1S" minBufferTime="PT1S">
	<Period id="0" start="PT0S">
		<AdaptationSet id="0" contentType="video" segmentAlignment="true" startWithSAP="1">
			<Representation id="0" mimeType="video/mp4" codecs="avc1.42c01e" bandwidth="1000000" width="640" height="360">
				<SegmentTemplate timescale="%d" initialization="init-stream$RepresentationID$.m4s"
					media="chunk-stream$RepresentationID$-$Number%%05d$.m4s" startNumber="1">
					<SegmentTimeline><S t="0" d="%d" r="%d"/></SegmentTimeline>
				</SegmentTemplate>
			</Representation>
		</AdaptationSet>
	</Period>
</MPD>
`, start.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339), tl.timescale, tl.duration, available-1)
	case strings.HasPrefix(path, "/dash-live/"):
		m.file(w, r, "dash-live/"+filepath.Base(path), "video/mp4")
	case path == "/subs/external.srt":
		m.file(w, r, "subtitle.srt", "application/x-subrip")
	default:
		http.NotFound(w, r)
	}
}

func countFiles(dir, suffix string) int {
	entries, _ := os.ReadDir(dir)
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), suffix) {
			n++
		}
	}
	return n
}

// parseDashTimeline reads the video timeline FFmpeg wrote for the live source.
func parseDashTimeline(t *testing.T, manifest string) dashTimeline {
	t.Helper()
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`timescale="(\d+)"[\s\S]*?<S t="0" d="(\d+)" r="(\d+)"`).FindStringSubmatch(string(data))
	if match == nil {
		t.Fatalf("unexpected live DASH source manifest:\n%s", data)
	}
	timescale, _ := strconv.Atoi(match[1])
	duration, _ := strconv.Atoi(match[2])
	repeat, _ := strconv.Atoi(match[3])
	return dashTimeline{timescale: timescale, duration: duration, total: repeat + 1}
}

// testCA issues a CA and a leaf for the media host names. The native harness
// trusts only this CA, so TLS verification stays fully enabled.
func testCA(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Stremio playback test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "media.test"},
		DNSNames: playbackHosts, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca-bundle.crt"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// fillSocks holds authenticated SOCKS5 CONNECT sessions to the provider's
// echo service until the sidecar's connection capacity is exhausted.
func fillSocks(t *testing.T, token string, count int) []net.Conn {
	t.Helper()
	var held []net.Conn
	for i := 0; i < count; i++ {
		c, err := net.Dial("tcp4", defaultProxyAddress)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		request := []byte{5, 1, 2, 1, byte(len(socksUsername))}
		request = append(request, socksUsername...)
		request = append(append(request, byte(len(token))), token...)
		ip := e2eServerIP.As4()
		request = append(append(request, 5, 1, 0, 1), ip[:]...)
		request = binary.BigEndian.AppendUint16(request, 7)
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 2+2+10)
		if _, err := ioReadFull(c, reply); err != nil || reply[3] != 0 || reply[5] != 0 {
			t.Fatalf("capacity filler %d: %v %x", i, err, reply)
		}
		_ = c.SetDeadline(time.Time{})
		held = append(held, c)
	}
	return held
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func sidecarToken(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "wg-sidecar.conf"))
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if value, ok := strings.CutPrefix(scanner.Text(), "token="); ok {
			return value
		}
	}
	t.Fatal("no sidecar token")
	return ""
}

// TestPlaybackOverWireGuard drives the real Player/VLC through HTTPS, HLS and
// DASH (including live refresh), external subtitles, rejected references and
// the failure/recovery scenarios: sidecar killed, tunnel down, tunnel DNS
// failure and SOCKS capacity exhaustion, plus offline playback while blocked.
func TestPlaybackOverWireGuard(t *testing.T) {
	native := os.Getenv("STREMIO_PLAYBACK_WG_TEST")
	fixtures := os.Getenv("STREMIO_PLAYBACK_FIXTURES")
	if native == "" || fixtures == "" || testing.Short() {
		t.Skip("run tests/run_playback_wireguard_tests.py")
	}
	server, config := startProvider(t)
	dir := t.TempDir()
	certificate := testCA(t, dir)

	direct, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var directHits sync.Map
	directServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Store(r.URL.Path, true)
		http.NotFound(w, r)
	})}
	go func() { _ = directServer.Serve(direct) }()
	t.Cleanup(func() { _ = directServer.Close() })

	media := &mediaServer{fixtures: fixtures, direct: "http://" + direct.Addr().String(),
		liveStart: map[string]time.Time{}, dashLive: parseDashTimeline(t, filepath.Join(fixtures, "dash-live/source.mpd"))}
	for _, port := range []uint16{80, 443} {
		listener, err := server.ListenTCP(port)
		if err != nil {
			t.Fatal(err)
		}
		if port == 443 {
			listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}})
		}
		httpServer := &http.Server{Handler: media, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = httpServer.Serve(listener) }()
		t.Cleanup(func() { _ = httpServer.Close() })
	}

	sup := &supervisor{t: t, config: config, dir: dir, pause: make(chan chan struct{}),
		started: make(chan sidecarSettings, 8), maxConnections: 16}
	ctx, cancel := context.WithCancel(context.Background())
	supervised := make(chan struct{})
	go func() { sup.run(ctx); close(supervised) }()
	t.Cleanup(func() { cancel(); <-supervised })

	output := &bytes.Buffer{}
	runCtx, runCancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer runCancel()
	command := exec.CommandContext(runCtx, native, dir)
	command.Env = append(os.Environ(), "STREMIO_PLAYBACK_LOCAL="+filepath.Join(fixtures, "progressive.mkv"),
		"STREMIO_PLAYBACK_DIRECT="+media.direct, "ASAN_OPTIONS=detect_leaks=0")
	if preload := os.Getenv("STREMIO_EGRESS_AUDIT"); preload != "" {
		command.Env = append(command.Env, "LD_PRELOAD="+preload, "STREMIO_EGRESS_LOG="+filepath.Join(dir, "egress.log"))
	}
	command.Stdout, command.Stderr = output, output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("STREMIO_E2E_VERBOSE") != "" {
			t.Logf("native output:\n%s", output.String())
		}
	})

	var resume chan struct{}
	var held []net.Conn
	steps := []struct {
		name   string
		action func()
	}{
		{"cut-sidecar", func() { resume = make(chan struct{}); sup.pause <- resume }},
		{"restore-sidecar", func() { close(resume) }},
		{"cut-tunnel", func() {
			if err := server.SetDown(); err != nil {
				t.Fatal(err)
			}
		}},
		{"restore-tunnel", func() {
			if err := server.SetUp(); err != nil {
				t.Fatal(err)
			}
		}},
		{"fail-dns", func() { server.SetDNSFailure(true) }},
		{"restore-dns", func() { server.SetDNSFailure(false) }},
		{"exhaust", func() { held = fillSocks(t, sidecarToken(t, dir), sup.maxConnections) }},
		{"release", func() {
			for _, c := range held {
				_ = c.Close()
			}
		}},
	}
	for _, step := range steps {
		waitFile(t, filepath.Join(dir, step.name), 4*time.Minute, exited)
		t.Logf("step %s", step.name)
		step.action()
		writeMarker(t, dir, step.name+"-done", "")
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("native harness failed: %v", err)
		}
	case <-time.After(4 * time.Minute):
		t.Fatal("native harness did not exit")
	}
	if log, err := os.ReadFile(filepath.Join(dir, "egress.log")); err == nil && len(log) > 0 {
		t.Fatalf("direct egress or system DNS attempted in VPN mode:\n%s", log)
	}
	if !strings.Contains(output.String(), "PLAYBACK_WG_OK") {
		t.Fatal("native harness did not report success")
	}
	directHits.Range(func(key, _ any) bool {
		t.Errorf("a loopback/direct server was contacted: %v", key)
		return true
	})

	requests := media.snapshot()
	var progressiveRanges []string
	for _, r := range requests {
		if r.Host == "media.test" && r.Path == "/progressive.mkv" {
			progressiveRanges = append(progressiveRanges, r.Range)
		}
		// Add-on credentials stay on the add-on's origin.
		if r.Host != "media.test" && (r.Auth != "" || r.Custom != "") {
			t.Errorf("cross-origin request %s%s received add-on headers", r.Host, r.Path)
		}
	}
	seekRange := false
	for _, value := range progressiveRanges {
		if offset, ok := strings.CutPrefix(value, "bytes="); ok {
			if start, err := strconv.ParseInt(strings.SplitN(offset, "-", 2)[0], 10, 64); err == nil && start > 0 {
				seekRange = true
			}
		}
	}
	if !seekRange {
		t.Errorf("no Range request beyond the start of the progressive file: %q", progressiveRanges)
	}
	expect := []struct {
		host, prefix string
		min          int
		what         string
	}{
		{"media.test", "/hls/start", 1, "HLS entry redirect"},
		{"cdn.test", "/hls/master.m3u8", 1, "HLS master after redirect"},
		{"cdn.test", "/hls/video/index.m3u8", 1, "HLS relative variant playlist"},
		{"cdn.test", "/hls/video/seg", 2, "HLS video segments"},
		{"audio.test", "/hls/audio/index.m3u8", 1, "HLS absolute cross-origin audio rendition"},
		{"audio.test", "/hls/audio/seg", 2, "HLS audio segments"},
		{"keys.test", "/hls/key.bin", 1, "HLS AES-128 key"},
		{"", "/hls-live/a/index.m3u8", 3, "HLS live playlist refreshes"},
		{"", "/hls-live/a/seg", 3, "HLS live segments"},
		{"media.test", "/dash/start", 1, "DASH entry redirect"},
		{"cdn.test", "/dash/manifest.mpd", 1, "DASH manifest after redirect"},
		{"cdn.test", "/dash/init-stream0.m4s", 1, "DASH video initialisation segment"},
		{"cdn.test", "/dash/chunk-stream0-", 2, "DASH video segments"},
		{"audio.test", "/dash/init-stream1.m4s", 1, "DASH absolute BaseURL audio initialisation"},
		{"audio.test", "/dash/chunk-stream1-", 2, "DASH audio segments"},
		{"", "/dash-live/a/manifest.mpd", 2, "DASH live manifest refreshes"},
		{"", "/dash-live/a/chunk-stream0-", 3, "DASH live segments"},
		{"cdn.test", "/hls/subs/index.m3u8", 1, "HLS WebVTT subtitle rendition"},
		{"cdn.test", "/hls/subs/sub", 1, "HLS WebVTT subtitle segments"},
		{"cdn.test", "/dash/subs/sub", 1, "DASH WebVTT subtitle segments"},
		{"media.test", "/subs/external.srt", 1, "external subtitle"},
	}
	for _, e := range expect {
		if got := media.count(e.host, e.prefix); got < e.min {
			t.Errorf("%s: %d requests to %s%s, want >= %d", e.what, got, e.host, e.prefix, e.min)
		}
	}
	report := map[string]any{}
	for _, e := range expect {
		report[e.what] = media.count(e.host, e.prefix)
	}
	report["total tunnel requests"] = len(requests)
	t.Logf("tunnel request summary: %v", report)
	if path := os.Getenv("STREMIO_E2E_REPORT"); path != "" {
		if result, err := os.ReadFile(filepath.Join(dir, "result.json")); err == nil {
			_ = os.WriteFile(filepath.Join(path, "playback-native.json"), result, 0o644)
		}
		var lines []string
		for key, value := range report {
			lines = append(lines, fmt.Sprintf("  %q: %v", key, value))
		}
		_ = os.WriteFile(filepath.Join(path, "playback-requests.json"),
			[]byte("{\n"+strings.Join(lines, ",\n")+"\n}\n"), 0o644)
	}
}
