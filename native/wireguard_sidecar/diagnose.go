package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/wgtest"
)

const (
	diagnosticDirectory = "/data/Stremio/wg-diagnostic"
	diagnosticAPI       = "127.0.0.1:9033"
	diagnosticProxy     = "127.0.0.1:9032"
)

type diagnosticOptions struct {
	config        []byte
	server        netip.Addr
	forwardedPort uint16
	throughputMB  int
	concurrency   int
	apiAddress    string
	proxyAddress  string
	// newTunnel lets tests inject a bind; nil uses the default.
	newTunnel func() *tunnel
}

type diagnosticResult struct {
	Name       string  `json:"name"`
	OK         bool    `json:"ok"`
	DurationMS int64   `json:"duration_ms"`
	Detail     string  `json:"detail,omitempty"`
	Value      float64 `json:"value,omitempty"`
	Unit       string  `json:"unit,omitempty"`
}

type diagnosticReport struct {
	Service     string             `json:"service"`
	Version     string             `json:"version"`
	GOOS        string             `json:"goos"`
	GOARCH      string             `json:"goarch"`
	GoVersion   string             `json:"go_version"`
	StartedAt   string             `json:"started_at"`
	Passed      bool               `json:"passed"`
	Results     []diagnosticResult `json:"results"`
	HeapInuseMB float64            `json:"heap_inuse_mb"`
	SysMB       float64            `json:"sys_mb"`
	PeakSysMB   float64            `json:"peak_sys_mb"`
	Goroutines  int                `json:"goroutines_after_shutdown"`
}

// runDiagnosticMain is the entry point of the diagnostic payload. On the PS5
// it takes no arguments and reads its inputs from diagnosticDirectory.
func runDiagnosticMain(arguments []string) int {
	flags := flag.NewFlagSet("wireguard-diagnostic", flag.ContinueOnError)
	directory := flags.String("dir", diagnosticDirectory, "directory with wg.conf and target.conf")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	report, err := diagnosticsFromDirectory(*directory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wireguard-diagnostic: %v\n", err)
		return 1
	}
	encoded, _ := json.MarshalIndent(report, "", "  ")
	_ = os.WriteFile(*directory+"/report.json", append(encoded, '\n'), 0o600)
	fmt.Fprintf(os.Stderr, "%s\n", encoded)
	if !report.Passed {
		return 1
	}
	return 0
}

func diagnosticsFromDirectory(directory string) (diagnosticReport, error) {
	config, err := readConfigFile(directory + "/wg.conf")
	if err != nil {
		return diagnosticReport{}, err
	}
	defer clear(config)
	target, err := os.ReadFile(directory + "/target.conf")
	if err != nil || len(target) > 4096 {
		return diagnosticReport{}, errors.New("target.conf unavailable")
	}
	options := diagnosticOptions{config: config, throughputMB: 32, concurrency: 16,
		apiAddress: diagnosticAPI, proxyAddress: diagnosticProxy}
	for _, line := range strings.Split(string(target), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "server":
			options.server, err = netip.ParseAddr(value)
		case "forwarded_port":
			var port int
			port, err = strconv.Atoi(value)
			options.forwardedPort = uint16(port)
		case "throughput_mb":
			options.throughputMB, err = strconv.Atoi(value)
		case "concurrency":
			options.concurrency, err = strconv.Atoi(value)
		}
		if err != nil {
			return diagnosticReport{}, errors.New("invalid target.conf")
		}
	}
	if !options.server.Is4() {
		return diagnosticReport{}, errors.New("target.conf needs server=<tunnel IPv4 of the test server>")
	}
	return runDiagnostics(context.Background(), options), nil
}

type diagnosticRun struct {
	options  diagnosticOptions
	report   diagnosticReport
	client   socksClient
	api      string
	token    string
	instance *sidecar
	peakSys  uint64
}

func runDiagnostics(ctx context.Context, options diagnosticOptions) diagnosticReport {
	if options.concurrency <= 0 {
		options.concurrency = 16
	}
	if options.forwardedPort == 0 {
		options.forwardedPort = 51413
	}
	run := &diagnosticRun{options: options}
	run.report = diagnosticReport{Service: sidecarService, Version: sidecarVersion, GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, GoVersion: runtime.Version(), StartedAt: time.Now().UTC().Format(time.RFC3339)}
	var token [16]byte
	_, _ = rand.Read(token[:])
	run.token = hex.EncodeToString(token[:])
	settings := defaultSidecarSettings()
	settings.token = token[:]
	settings.forwardedPort = options.forwardedPort

	active := &tunnel{}
	if options.newTunnel != nil {
		active = options.newTunnel()
	}
	ok := run.step("direct WireGuard endpoint connection and configuration", func() (string, error) {
		return "", active.replace(options.config)
	})
	if !ok {
		return run.finish()
	}
	instance, err := startSidecar(active, settings, options.apiAddress, options.proxyAddress)
	if !run.step("loopback API and SOCKS5 endpoints", func() (string, error) { return "", err }) {
		active.clear()
		return run.finish()
	}
	run.instance = instance
	run.api = "http://" + options.apiAddress
	run.client = socksClient{proxy: options.proxyAddress, token: run.token}
	target := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(options.server, port) }

	run.step("tunnel handshake and data plane", func() (string, error) { return run.waitConnected(ctx, 30*time.Second) })
	run.step("management channel rejects missing token", func() (string, error) {
		client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
		response, err := client.Get(run.api + "/health")
		if err != nil {
			return "", err
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			return "", fmt.Errorf("status %d", response.StatusCode)
		}
		return "401", nil
	})
	run.step("tunnel DNS", func() (string, error) {
		var result struct{ Addresses []string }
		if err := run.apiGet("/resolve?host=diagnostic.test", &result); err != nil {
			return "", err
		}
		if len(result.Addresses) == 0 || result.Addresses[0] != options.server.String() {
			return "", fmt.Errorf("unexpected answer %v", result.Addresses)
		}
		return result.Addresses[0], nil
	})
	run.step("outgoing TCP", func() (string, error) { return "", run.echoTCP(ctx, target(wgtest.PortEcho), 4096) })
	run.step("outgoing TCP by tunnel DNS name", func() (string, error) {
		connection, err := run.client.connectHost(ctx, "diagnostic.test", wgtest.PortEcho)
		if err != nil {
			return "", err
		}
		defer connection.Close()
		return "", echo(connection, 512)
	})
	run.step("outgoing UDP to multiple destinations", func() (string, error) { return run.udpMulti(ctx) })
	run.step("incoming TCP on forwarded port", func() (string, error) { return run.inboundTCP(ctx) })
	run.step("incoming UDP on forwarded port", func() (string, error) { return run.inboundUDP(ctx) })
	run.step("simultaneous connections", func() (string, error) { return run.concurrent(ctx) })
	if options.throughputMB > 0 {
		run.throughput(ctx)
	}
	run.step("tunnel interruption fails closed and recovers", func() (string, error) { return run.interruption(ctx) })
	run.sampleMemory()
	run.step("clean termination", func() (string, error) { return run.terminate() })
	return run.finish()
}

func (run *diagnosticRun) step(name string, test func() (string, error)) bool {
	started := time.Now()
	detail, err := test()
	result := diagnosticResult{Name: name, OK: err == nil, DurationMS: time.Since(started).Milliseconds(), Detail: detail}
	if err != nil {
		result.Detail = err.Error()
	}
	run.report.Results = append(run.report.Results, result)
	fmt.Fprintf(os.Stderr, "wireguard-diagnostic: %s: ok=%v %s\n", name, result.OK, result.Detail)
	run.sampleMemory()
	return err == nil
}

func (run *diagnosticRun) finish() diagnosticReport {
	if run.instance != nil {
		run.instance.shutdown()
		run.instance = nil
	}
	run.report.Passed = len(run.report.Results) > 0
	for _, result := range run.report.Results {
		run.report.Passed = run.report.Passed && result.OK
	}
	runtime.GC()
	debug.FreeOSMemory()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	run.report.HeapInuseMB = float64(stats.HeapInuse) / (1 << 20)
	run.report.SysMB = float64(stats.Sys) / (1 << 20)
	run.report.PeakSysMB = float64(run.peakSys) / (1 << 20)
	run.report.Goroutines = runtime.NumGoroutine()
	return run.report
}

func (run *diagnosticRun) sampleMemory() {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	if stats.Sys > run.peakSys {
		run.peakSys = stats.Sys
	}
}

func (run *diagnosticRun) apiGet(path string, output any) error {
	request, _ := http.NewRequest(http.MethodGet, run.api+path, nil)
	request.Header.Set("Authorization", "Bearer "+run.token)
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(output)
}

func (run *diagnosticRun) waitConnected(ctx context.Context, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		var health healthStatus
		if err := run.apiGet("/health", &health); err == nil && health.Tunnel == "up" &&
			health.DataplaneAgeS >= 0 && health.Service == sidecarService && health.Protocol == sidecarProtocol {
			return fmt.Sprintf("handshake_age_s=%d dataplane_age_s=%d", health.HandshakeAgeS, health.DataplaneAgeS), nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", errors.New("tunnel did not report a handshake and a data-plane answer")
}

func echo(connection net.Conn, size int) error {
	payload := make([]byte, size)
	_, _ = rand.Read(payload)
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	errs := make(chan error, 1)
	go func() { _, err := connection.Write(payload); errs <- err }()
	reply := make([]byte, size)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return err
	}
	if err := <-errs; err != nil {
		return err
	}
	if string(reply) != string(payload) {
		return errors.New("echo mismatch")
	}
	return nil
}

func (run *diagnosticRun) echoTCP(ctx context.Context, target netip.AddrPort, size int) error {
	connection, err := run.client.connect(ctx, target)
	if err != nil {
		return err
	}
	defer connection.Close()
	return echo(connection, size)
}

func (run *diagnosticRun) udpMulti(ctx context.Context) (string, error) {
	association, err := run.client.associate(ctx, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if err != nil {
		return "", err
	}
	defer association.Close()
	first := netip.AddrPortFrom(run.options.server, wgtest.PortEcho)
	second := netip.AddrPortFrom(run.options.server, wgtest.PortEcho2)
	seen := map[netip.AddrPort]string{}
	for attempt := 0; attempt < 5 && len(seen) < 2; attempt++ {
		for _, destination := range []netip.AddrPort{first, second} {
			if _, ok := seen[destination]; !ok {
				_ = association.send(destination, []byte("datagram"))
			}
		}
		deadline := time.Now().Add(time.Second)
		for len(seen) < 2 && time.Now().Before(deadline) {
			source, payload, err := association.receive(deadline)
			if err != nil {
				break
			}
			seen[source] = string(payload)
		}
	}
	if seen[first] != "datagram" || seen[second] != "echo2:datagram" {
		return "", fmt.Errorf("replies %v", seen)
	}
	return "2 destinations, sources preserved", nil
}

func randomToken() string {
	var token [8]byte
	_, _ = rand.Read(token[:])
	return hex.EncodeToString(token[:])
}

func (run *diagnosticRun) requestCallback(ctx context.Context, kind string, token string) error {
	control, err := run.client.connect(ctx, netip.AddrPortFrom(run.options.server, wgtest.PortCallback))
	if err != nil {
		return err
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(control, "%s %d %s\n", kind, run.options.forwardedPort, token); err != nil {
		return err
	}
	line, err := bufio.NewReader(control).ReadString('\n')
	if err != nil {
		return err
	}
	if line != "ok\n" {
		return errors.New("test server could not reach the forwarded port")
	}
	return nil
}

func (run *diagnosticRun) inboundTCP(ctx context.Context) (string, error) {
	pending, bound, err := run.client.bind(ctx)
	if err != nil {
		return "", err
	}
	defer pending.Close()
	if bound.Port() != run.options.forwardedPort {
		return "", fmt.Errorf("bound %s", bound)
	}
	token := randomToken()
	callback := make(chan error, 1)
	go func() { callback <- run.requestCallback(ctx, "tcp", token) }()
	remote, err := run.client.acceptBind(pending, 20*time.Second)
	if err != nil {
		return "", err
	}
	if remote.Addr() != run.options.server {
		return "", fmt.Errorf("remote %s", remote)
	}
	expected, _ := hex.DecodeString(token)
	received := make([]byte, len(expected))
	if _, err := io.ReadFull(pending, received); err != nil || string(received) != string(expected) {
		return "", errors.New("inbound payload mismatch")
	}
	if _, err := pending.Write(received); err != nil {
		return "", err
	}
	if err := <-callback; err != nil {
		return "", err
	}
	return "remote " + remote.String(), nil
}

func (run *diagnosticRun) inboundUDP(ctx context.Context) (string, error) {
	association, err := run.client.associate(ctx,
		netip.AddrPortFrom(netip.IPv4Unspecified(), run.options.forwardedPort))
	if err != nil {
		return "", err
	}
	defer association.Close()
	// The relay learns the client's UDP source from its first datagram.
	_ = association.send(netip.AddrPortFrom(run.options.server, wgtest.PortEcho), []byte("register"))
	token := randomToken()
	callback := make(chan error, 1)
	go func() { callback <- run.requestCallback(ctx, "udp", token) }()
	expected, _ := hex.DecodeString(token)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		source, payload, err := association.receive(deadline)
		if err != nil {
			break
		}
		if string(payload) == string(expected) {
			if source.Addr() != run.options.server {
				return "", fmt.Errorf("source %s", source)
			}
			if err := <-callback; err != nil {
				return "", err
			}
			return "remote " + source.String(), nil
		}
	}
	return "", errors.New("no unsolicited datagram arrived on the forwarded port")
}

func (run *diagnosticRun) concurrent(ctx context.Context) (string, error) {
	var wait sync.WaitGroup
	errs := make(chan error, run.options.concurrency)
	for i := 0; i < run.options.concurrency; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errs <- run.echoTCP(ctx, netip.AddrPortFrom(run.options.server, wgtest.PortEcho), 64*1024)
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return "", err
		}
	}
	return strconv.Itoa(run.options.concurrency) + " connections", nil
}

func (run *diagnosticRun) throughput(ctx context.Context) {
	size := uint64(run.options.throughputMB) << 20
	measure := func(name string, transfer func(net.Conn) error, port uint16) {
		started := time.Now()
		var rate float64
		ok := run.step(name, func() (string, error) {
			connection, err := run.client.connect(ctx, netip.AddrPortFrom(run.options.server, port))
			if err != nil {
				return "", err
			}
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(5 * time.Minute))
			if err := transfer(connection); err != nil {
				return "", err
			}
			rate = float64(size) / (1 << 20) / time.Since(started).Seconds()
			return fmt.Sprintf("%d MiB", run.options.throughputMB), nil
		})
		if ok {
			last := &run.report.Results[len(run.report.Results)-1]
			last.Value, last.Unit = rate, "MiB/s"
		}
	}
	measure("sustained download throughput", func(c net.Conn) error {
		var request [8]byte
		binary.BigEndian.PutUint64(request[:], size)
		if _, err := c.Write(request[:]); err != nil {
			return err
		}
		received, err := io.Copy(io.Discard, io.LimitReader(c, int64(size)))
		if err == nil && uint64(received) != size {
			err = fmt.Errorf("received %d bytes", received)
		}
		return err
	}, wgtest.PortSource)
	measure("sustained upload throughput", func(c net.Conn) error {
		chunk := make([]byte, 64*1024)
		for sent := uint64(0); sent < size; sent += uint64(len(chunk)) {
			if _, err := c.Write(chunk); err != nil {
				return err
			}
		}
		if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			return err
		}
		var reply [8]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil {
			return err
		}
		if binary.BigEndian.Uint64(reply[:]) != size {
			return errors.New("sink count mismatch")
		}
		return nil
	}, wgtest.PortSink)
}

// interruption removes the tunnel as a dead peer would, checks that open and
// new connections fail without any fallback, then restores it.
func (run *diagnosticRun) interruption(ctx context.Context) (string, error) {
	open, err := run.client.connect(ctx, netip.AddrPortFrom(run.options.server, wgtest.PortEcho))
	if err != nil {
		return "", err
	}
	defer open.Close()
	active := run.instance.tunnel
	active.clear()
	var health healthStatus
	if err := run.apiGet("/health", &health); err != nil || health.Tunnel != "down" {
		return "", errors.New("health did not report the tunnel down")
	}
	_ = open.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = open.Write([]byte("x"))
	var buffer [1]byte
	if _, err := open.Read(buffer[:]); err == nil {
		return "", errors.New("connection survived the interruption")
	}
	if connection, err := run.client.connect(ctx, netip.AddrPortFrom(run.options.server, wgtest.PortEcho)); err == nil {
		connection.Close()
		return "", errors.New("CONNECT succeeded without a tunnel")
	}
	started := time.Now()
	if err := active.replace(run.options.config); err != nil {
		return "", err
	}
	if _, err := run.waitConnected(ctx, 30*time.Second); err != nil {
		return "", err
	}
	if err := run.echoTCP(ctx, netip.AddrPortFrom(run.options.server, wgtest.PortEcho), 1024); err != nil {
		return "", err
	}
	return fmt.Sprintf("recovered in %d ms", time.Since(started).Milliseconds()), nil
}

func (run *diagnosticRun) terminate() (string, error) {
	instance := run.instance
	run.instance = nil
	instance.shutdown()
	if connection, err := net.DialTimeout("tcp4", run.options.proxyAddress, time.Second); err == nil {
		connection.Close()
		return "", errors.New("SOCKS5 endpoint still accepts connections")
	}
	if connection, err := net.DialTimeout("tcp4", run.options.apiAddress, time.Second); err == nil {
		connection.Close()
		return "", errors.New("API endpoint still accepts connections")
	}
	return "endpoints closed", nil
}
