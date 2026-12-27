package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	defaultConfigPath = "/data/StremioPlus/wg-probe.conf"
	tcpProbeTarget    = "1.1.1.1:443"
)

func main() {
	configPath := flag.String("config", defaultConfigPath, "path to a local WireGuard wg-quick configuration")
	flag.Parse()
	if err := run(*configPath); err != nil {
		fmt.Fprintf(os.Stderr, "WireGuard probe failed: %v\n", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	info, err := os.Stat(configPath)
	if err != nil {
		return fmt.Errorf("cannot read the local configuration file")
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 64*1024 {
		return errors.New("configuration file must be a regular file no larger than 64 KiB")
	}
	input, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("cannot read the local configuration file")
	}
	defer zero(input)
	config, err := parseConfig(input)
	if err != nil {
		return err
	}
	if !routesProbeTraffic(config) {
		return errors.New("AllowedIPs must route the test address and configured DNS through the peer")
	}

	addresses := make([]netip.Addr, 0, len(config.addresses))
	for _, prefix := range config.addresses {
		addresses = append(addresses, prefix.Addr())
	}
	tunDevice, tunnelNet, err := netstack.CreateNetTUN(addresses, config.dns, config.mtu)
	if err != nil {
		return fmt.Errorf("create userspace network stack: %w", err)
	}
	wg := device.NewDevice(tunDevice, conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, "wireguard-probe: "))
	defer wg.Close()

	if err := wg.IpcSet(config.uapi()); err != nil {
		return fmt.Errorf("configure userspace WireGuard device: %w", err)
	}
	if err := wg.Up(); err != nil {
		return fmt.Errorf("start userspace WireGuard device: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := waitForHandshake(ctx, wg); err != nil {
		return err
	}
	lookupCtx, lookupCancel := context.WithTimeout(ctx, 8*time.Second)
	addressesFound, err := tunnelNet.LookupContextHost(lookupCtx, "example.com")
	lookupCancel()
	if err != nil || len(addressesFound) == 0 {
		return errors.New("DNS lookup through the userspace tunnel failed")
	}
	connectCtx, connectCancel := context.WithTimeout(ctx, 8*time.Second)
	conn, err := tunnelNet.DialContextTCPAddrPort(connectCtx, netip.MustParseAddrPort(tcpProbeTarget))
	connectCancel()
	if err != nil {
		return errors.New("TCP connection through the userspace tunnel failed")
	}
	_ = conn.Close()

	fmt.Println("WireGuard userspace probe: PASS")
	fmt.Println("Peer handshake: received")
	fmt.Println("DNS via configured tunnel resolver: passed")
	fmt.Println("TCP via tunnel to 1.1.1.1:443: connected")
	fmt.Println("No PS5 system routes were changed.")
	return nil
}

func routesProbeTraffic(config tunnelConfig) bool {
	testIP := netip.MustParseAddr("1.1.1.1")
	routedDNS := make([]bool, len(config.dns))
	routedTCP := false
	for _, route := range config.peer.allowedIPs {
		if route.Contains(testIP) {
			routedTCP = true
		}
		for i, dns := range config.dns {
			if route.Contains(dns) {
				routedDNS[i] = true
			}
		}
	}
	if !routedTCP {
		return false
	}
	for _, routed := range routedDNS {
		if !routed {
			return false
		}
	}
	return true
}

func waitForHandshake(ctx context.Context, wg *device.Device) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := wg.IpcGet()
		if err == nil && hasHandshake(status) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("peer handshake was not received before timeout")
		case <-ticker.C:
		}
	}
}

func hasHandshake(status string) bool {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "last_handshake_time_sec=") {
			continue
		}
		value := strings.TrimPrefix(line, "last_handshake_time_sec=")
		if value != "0" && value != "" {
			return true
		}
	}
	return false
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
