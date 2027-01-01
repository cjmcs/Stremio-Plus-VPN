// wg-test-server is the controlled WireGuard peer for PS5 hardware
// validation. It is a test tool only; the released app never depends on it.
//
//	wg-test-server -init DIR -endpoint 192.168.1.20   # keys and PS5 files
//	wg-test-server -state DIR                          # userspace WireGuard peer
//	wg-test-server -services-only -server-ip 10.99.0.1 -client-ip 10.99.0.2
//	                                                   # services on a wg-quick interface
package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/wgtest"
)

func main() {
	initDir := flag.String("init", "", "write new keys, server state and PS5 files into DIR")
	endpoint := flag.String("endpoint", "", "with -init: IPv4 address of this machine as seen by the PS5")
	statePath := flag.String("state", "", "run the userspace peer from DIR/server.state")
	listen := flag.String("listen", "0.0.0.0:51820", "WireGuard UDP listen address")
	servicesOnly := flag.Bool("services-only", false, "serve test services on a host address (kernel WireGuard)")
	serverIP := flag.String("server-ip", "10.99.0.1", "server tunnel address")
	clientIP := flag.String("client-ip", "10.99.0.2", "PS5 tunnel address")
	forwarded := flag.Int("forwarded-port", 51413, "with -init: port the PS5 listens on inside the tunnel")
	flag.Parse()

	switch {
	case *initDir != "":
		exitOn(initialise(*initDir, *endpoint, *listen, *serverIP, *clientIP, *forwarded))
	case *servicesOnly:
		services, err := wgtest.StartServices(wgtest.HostNetwork{},
			netip.MustParseAddr(*serverIP), netip.MustParseAddr(*clientIP))
		exitOn(err)
		fmt.Printf("test services on %s; callbacks go to %s\n", *serverIP, *clientIP)
		wait()
		services.Close()
	case *statePath != "":
		options, err := loadState(filepath.Join(*statePath, "server.state"))
		exitOn(err)
		options.Listen, err = netip.ParseAddrPort(*listen)
		exitOn(err)
		server, err := wgtest.Start(options)
		exitOn(err)
		fmt.Printf("WireGuard test peer on UDP %d, services on %s\n", server.Port(), options.ServerIP)
		wait()
		server.Close()
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func wait() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
}

func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "wg-test-server:", err)
		os.Exit(1)
	}
}

func initialise(directory, endpoint, listen, serverIP, clientIP string, forwarded int) error {
	host, err := netip.ParseAddr(endpoint)
	if err != nil || !host.Is4() {
		return fmt.Errorf("-endpoint must be this machine's IPv4 address")
	}
	listenAddress, err := netip.ParseAddrPort(listen)
	if err != nil {
		return err
	}
	serverKey, err := wgtest.NewKey()
	if err != nil {
		return err
	}
	clientKey, err := wgtest.NewKey()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(directory, "ps5"), 0o700); err != nil {
		return err
	}
	state := fmt.Sprintf("server_private=%s\nserver_public=%s\nclient_private=%s\nclient_public=%s\nserver_ip=%s\nclient_ip=%s\n",
		serverKey.Private, serverKey.Public, clientKey.Private, clientKey.Public, serverIP, clientIP)
	if err := os.WriteFile(filepath.Join(directory, "server.state"), []byte(state), 0o600); err != nil {
		return err
	}
	client := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = 1420\n\n"+
		"[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		clientKey.Private, clientIP, serverIP, serverKey.Public, netip.AddrPortFrom(host, listenAddress.Port()))
	if err := os.WriteFile(filepath.Join(directory, "ps5", "wg.conf"), []byte(client), 0o600); err != nil {
		return err
	}
	target := fmt.Sprintf("server=%s\nforwarded_port=%d\nthroughput_mb=64\nconcurrency=32\n", serverIP, forwarded)
	if err := os.WriteFile(filepath.Join(directory, "ps5", "target.conf"), []byte(target), 0o600); err != nil {
		return err
	}
	// A matching wg-quick server configuration for tests with kernel WireGuard.
	kernel := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = %d\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n",
		serverKey.Private, serverIP, listenAddress.Port(), clientKey.Public, clientIP)
	if err := os.WriteFile(filepath.Join(directory, "wg-quick-server.conf"), []byte(kernel), 0o600); err != nil {
		return err
	}
	fmt.Printf("Wrote %s/server.state, %s/wg-quick-server.conf and %s/ps5/{wg.conf,target.conf}\n",
		directory, directory, directory)
	return nil
}

func loadState(path string) (wgtest.Options, error) {
	file, err := os.Open(path)
	if err != nil {
		return wgtest.Options{}, err
	}
	defer file.Close()
	values := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if ok {
			values[key] = value
		}
	}
	serverIP, err := netip.ParseAddr(values["server_ip"])
	if err != nil {
		return wgtest.Options{}, fmt.Errorf("server.state: server_ip")
	}
	clientIP, err := netip.ParseAddr(values["client_ip"])
	if err != nil {
		return wgtest.Options{}, fmt.Errorf("server.state: client_ip")
	}
	return wgtest.Options{ServerIP: serverIP, ClientIP: clientIP,
		ServerKey: wgtest.Key{Private: values["server_private"], Public: values["server_public"]},
		ClientKey: wgtest.Key{Private: values["client_private"], Public: values["client_public"]}}, nil
}
