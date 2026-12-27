package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	defaultConfigPath = "/data/Stremio/wg-probe.conf"
	tcpProbeTarget    = "1.1.1.1:443"
	maxConfigSize     = 64 * 1024
	shutdownTimeout   = 5 * time.Second
)

func main() {
	stage("Go main entered")
	configPath := flag.String("config", defaultConfigPath, "path to a local WireGuard wg-quick configuration")
	flag.Parse()
	if err := run(*configPath); err != nil {
		stage("probe failed")
		fmt.Fprintf(os.Stderr, "WireGuard probe failed: %v\n", err)
		os.Exit(1)
	}
	stage("probe completed")
}

func run(configPath string) (result error) {
	stage("opening config file")
	input, err := readConfigFile(configPath)
	if err != nil {
		return err
	}
	defer zero(input)
	stage("config file read")
	stage("parsing config")
	config, err := parseConfig(input)
	if err != nil {
		return err
	}
	defer config.clearSecrets()
	stage("config parsed")
	if !routesProbeTraffic(config) {
		return errors.New("AllowedIPs must route the test address and configured DNS through the peer")
	}
	stage("probe routes validated")

	addresses := make([]netip.Addr, 0, len(config.addresses))
	for _, prefix := range config.addresses {
		addresses = append(addresses, prefix.Addr())
	}
	stage("creating userspace network stack")
	tunDevice, tunnelNet, err := netstack.CreateNetTUN(addresses, config.dns, config.mtu)
	if err != nil {
		return fmt.Errorf("create userspace network stack: %w", err)
	}
	stage("userspace network stack created")
	stage("creating WireGuard device")
	wg := device.NewDevice(tunDevice, conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, ""))
	stage("WireGuard device created")
	defer func() {
		stage("closing WireGuard device")
		if err := closeWithTimeout(wg.Close, shutdownTimeout); err != nil {
			stage("WireGuard device shutdown timed out")
			result = errors.Join(result, err)
			return
		}
		stage("WireGuard device closed")
	}()

	stage("preparing WireGuard device configuration")
	uapi := config.uapi()
	stage("configuring WireGuard device")
	err = wg.IpcSet(string(uapi))
	zero(uapi)
	config.clearSecrets()
	if err != nil {
		stage("WireGuard device config rejected")
		return errors.New("configuration was rejected by the WireGuard device")
	}
	stage("WireGuard device configured")
	stage("starting WireGuard device")
	if err := wg.Up(); err != nil {
		return errors.New("could not start the userspace WireGuard device")
	}
	stage("WireGuard device started")

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	stage("starting tunneled DNS lookup")
	lookupCtx, lookupCancel := context.WithTimeout(ctx, 8*time.Second)
	addressesFound, err := tunnelNet.LookupContextHost(lookupCtx, "example.com")
	lookupCancel()
	if err != nil || len(addressesFound) == 0 {
		return errors.New("DNS lookup through the userspace tunnel failed")
	}
	stage("tunneled DNS lookup succeeded")
	stage("starting tunneled TCP connection")
	connectCtx, connectCancel := context.WithTimeout(ctx, 8*time.Second)
	conn, err := tunnelNet.DialContextTCPAddrPort(connectCtx, netip.MustParseAddrPort(tcpProbeTarget))
	connectCancel()
	if err != nil {
		return errors.New("TCP connection through the userspace tunnel failed")
	}
	_ = conn.Close()

	stage("tunneled TCP connection succeeded")
	fmt.Println("WireGuard userspace probe: PASS")
	fmt.Println("WireGuard peer handshake: succeeded (tunneled traffic received responses)")
	fmt.Println("DNS via configured tunnel resolver: passed")
	fmt.Println("TCP via tunnel to 1.1.1.1:443: connected")
	fmt.Println("No PS5 system routes were changed.")
	return nil
}

func closeWithTimeout(closeDevice func(), timeout time.Duration) error {
	done := make(chan struct{})
	go func() {
		closeDevice()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errors.New("WireGuard device shutdown timed out")
	}
}

func stage(name string) {
	fmt.Fprintf(os.Stderr, "wireguard-probe: stage=%s\n", name)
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

func readConfigFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open the local configuration file")
	}
	file := os.NewFile(uintptr(fd), "wireguard-config")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("cannot open the local configuration file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxConfigSize {
		return nil, errors.New("configuration file must be a regular file no larger than 64 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil || len(data) == 0 || len(data) > maxConfigSize {
		zero(data)
		return nil, errors.New("configuration file could not be read within the size limit")
	}
	return data, nil
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
