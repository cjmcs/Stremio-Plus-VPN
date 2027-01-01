package main

import (
	"context"
	"crypto/rand"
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
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
)

const (
	defaultAPIAddress   = "127.0.0.1:9023"
	defaultProxyAddress = "127.0.0.1:9022"
	defaultConfigPath   = "/data/Stremio/wg.conf"
	maxConfigSize       = 64 * 1024
	shutdownTimeout     = 5 * time.Second
)

// buildMode is set with -ldflags "-X main.buildMode=diagnostic" for the
// diagnostic payload, which runs the same code with a self-test driver.
var buildMode = "sidecar"

type api struct {
	tunnel      *tunnel
	settings    sidecarSettings
	instance    string
	stop        chan struct{}
	once        sync.Once
	resolve     func(context.Context, string) ([]netip.Addr, error)
	proxyListen string
}

func (a *api) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.settings.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/health" && r.Method == http.MethodGet:
		status := a.tunnel.status()
		status.Instance = a.instance
		status.ProxyListen = a.proxyListen
		status.InboundPort = a.settings.forwardedPort
		status.TunnelTCPPort = a.settings.tcpPort()
		status.TunnelUDPPort = a.settings.udpPort()
		writeJSON(w, http.StatusOK, status)
	case r.URL.Path == "/resolve" && r.Method == http.MethodGet:
		host := r.URL.Query().Get("host")
		if !validDomainName(host) {
			http.Error(w, "invalid hostname", http.StatusBadRequest)
			return
		}
		resolve := a.resolve
		if resolve == nil {
			resolve = a.tunnel.resolveIPv4
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		addresses, err := resolve(ctx, host)
		cancel()
		values := make([]string, 0, len(addresses))
		for _, address := range addresses {
			if safeDestination(address) {
				values = append(values, address.String())
			}
		}
		if err != nil || len(values) == 0 {
			http.Error(w, "tunneled DNS lookup failed", http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Addresses []string `json:"addresses"`
		}{Addresses: values})
	case r.URL.Path == "/stats" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, a.tunnel.stats())
	case r.URL.Path == "/stop" && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusNoContent)
		a.once.Do(func() { close(a.stop) })
	case r.URL.Path == "/stats" || r.URL.Path == "/health" || r.URL.Path == "/resolve":
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	case r.URL.Path == "/stop":
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func stage(name string) {
	fmt.Fprintf(os.Stderr, "wireguard-sidecar: stage=%s\n", name)
}

// readPrivateFile reads a small regular file that only its owner can access.
func readPrivateFile(path string, limit int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open local file")
	}
	file := os.NewFile(uintptr(fd), "private-file")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("cannot open local file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("local file must be a private regular file within the size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("local file could not be read within the size limit")
	}
	return data, nil
}

func readConfigFile(path string) ([]byte, error) {
	data, err := readPrivateFile(path, maxConfigSize)
	if err != nil {
		return nil, errors.New("local WireGuard configuration must be a private regular file no larger than 64 KiB")
	}
	return data, nil
}

func loadSettings(path string) (sidecarSettings, error) {
	data, err := readPrivateFile(path, 4096)
	if err != nil {
		return sidecarSettings{}, errors.New("sidecar settings unavailable")
	}
	defer clear(data)
	return parseSidecarSettings(data)
}

func loopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newInstanceID() string {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// sidecar is one running instance: tunnel, API and SOCKS endpoints.
type sidecar struct {
	tunnel   *tunnel
	api      *api
	server   *http.Server
	proxy    net.Listener
	apiErr   chan error
	proxyEnd chan struct{}
}

func startSidecar(active *tunnel, settings sidecarSettings, apiAddress, proxyAddress string) (*sidecar, error) {
	if !loopbackAddress(apiAddress) || !loopbackAddress(proxyAddress) {
		return nil, errors.New("API and SOCKS5 endpoints must bind to loopback")
	}
	apiListener, err := net.Listen("tcp4", apiAddress)
	if err != nil {
		return nil, errors.New("could not listen for API requests")
	}
	proxyListener, err := net.Listen("tcp4", proxyAddress)
	if err != nil {
		_ = apiListener.Close()
		return nil, errors.New("could not listen for proxy connections")
	}
	handler := &api{tunnel: active, settings: settings, instance: newInstanceID(),
		stop: make(chan struct{}), proxyListen: proxyListener.Addr().String()}
	instance := &sidecar{
		tunnel: active, api: handler, proxy: proxyListener,
		server: &http.Server{Handler: http.HandlerFunc(handler.serveHTTP),
			ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 * 1024},
		apiErr: make(chan error, 1), proxyEnd: make(chan struct{}),
	}
	go func() { instance.apiErr <- instance.server.Serve(apiListener) }()
	server := newSOCKSServer(active, active, settings)
	go func() { server.serve(proxyListener); close(instance.proxyEnd) }()
	return instance, nil
}

func (instance *sidecar) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	_ = instance.server.Shutdown(ctx)
	_ = instance.proxy.Close()
	<-instance.proxyEnd
	instance.tunnel.clear()
}

// softMemoryLimit keeps the netstack's buffers from growing the heap without
// bound on the console; GOMEMLIMIT still overrides it.
const softMemoryLimit = 160 << 20

func main() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(softMemoryLimit)
	}
	if buildMode == "diagnostic" {
		os.Exit(runDiagnosticMain(os.Args[1:]))
	}
	stage("Go main entered")
	configPath := flag.String("config", defaultConfigPath, "path to the local WireGuard config")
	settingsPath := flag.String("settings", defaultSettingsPath, "path to the app-written sidecar settings")
	apiAddress := flag.String("listen", defaultAPIAddress, "loopback health/stop API address")
	proxyAddress := flag.String("proxy", defaultProxyAddress, "SOCKS5 proxy address")
	flag.Parse()

	settings, err := loadSettings(*settingsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wireguard-sidecar: startup failed: %v\n", err)
		os.Exit(1)
	}
	stage("opening local configuration")
	activeTunnel := &tunnel{}
	input, configErr := readConfigFile(*configPath)
	if configErr == nil {
		configErr = activeTunnel.replace(input)
		clear(input)
	}
	if configErr != nil {
		fmt.Fprintf(os.Stderr, "wireguard-sidecar: startup failed: %v\n", configErr)
		os.Exit(1)
	}
	instance, err := startSidecar(activeTunnel, settings, *apiAddress, *proxyAddress)
	if err != nil {
		activeTunnel.clear()
		fmt.Fprintf(os.Stderr, "wireguard-sidecar: %v\n", err)
		os.Exit(1)
	}
	stage("sidecar ready")
	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-signalCh:
	case <-instance.api.stop:
	case <-instance.proxyEnd:
		stage("SOCKS listener stopped")
	case err := <-instance.apiErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "wireguard-sidecar: server stopped")
		}
	}
	stage("shutting down sidecar")
	instance.shutdown()
	stage("sidecar stopped")
}
