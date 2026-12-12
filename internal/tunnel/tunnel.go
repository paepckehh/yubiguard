// Package tunnel brings a WireGuard interface up and keeps it running.
//
// The WireGuard device itself comes from upstream. This package hands it three
// things: the TUN device, the key that lives on the YubiKey, and the
// configuration parsed from wg.conf.
package tunnel

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"paepcke.de/yubiguard-go/internal/config"
	"paepcke.de/yubiguard-go/internal/yubikey"
)

// Name is the TUN interface name.
var Name = "yubiguard"

var ErrKeyMismatch = errors.New("the YubiKey holds a different key than the config names")

// Tunnel is a running WireGuard interface.
type Tunnel struct {
	cfg    *config.Config
	key    yubikey.Key
	device *device.Device
	tun    tun.Device
	once   sync.Once
	closed chan struct{}
}

// New opens the card, checks it against the config and creates the interface.
// The interface is not up until Up is called.
func New(cfg *config.Config, key yubikey.Key, verbose bool) (*Tunnel, error) {
	if key.PublicKey() != cfg.CardPublicKey {
		return nil, ErrKeyMismatch
	}
	level := device.LogLevelError
	if verbose {
		level = device.LogLevelVerbose
	}
	tunDev, err := tun.CreateTUN(Name, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("creating the TUN device %s: %w", Name, err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(level, "yubiguard: "))
	dev.SetExternalStaticKey(device.NoisePublicKey(key.PublicKey()), func(peer device.NoisePublicKey) ([32]byte, error) {
		return key.SharedSecret([32]byte(peer))
	})
	if err := dev.IpcSet(deviceConfig(cfg)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configuring the WireGuard device: %w", err)
	}
	return &Tunnel{cfg: cfg, key: key, device: dev, tun: tunDev, closed: make(chan struct{})}, nil
}

// Up brings the interface up and applies addresses, routes and DNS.
func (t *Tunnel) Up() error {
	if err := t.device.Up(); err != nil {
		return err
	}
	name, err := t.tun.Name()
	if err != nil {
		return err
	}
	if err := configure(name, t.cfg); err != nil {
		t.device.Down()
		return fmt.Errorf("configuring addresses and routes: %w", err)
	}
	return nil
}

// Close removes addresses, routes and DNS settings and closes the interface.
func (t *Tunnel) Close() error {
	var err error
	t.once.Do(func() {
		name, nameErr := t.tun.Name()
		if nameErr == nil {
			err = teardown(name, t.cfg)
		}
		t.device.Close()
		close(t.closed)
	})
	return err
}

// Done is closed when the tunnel is closed.
func (t *Tunnel) Done() <-chan struct{} { return t.closed }

// deviceConfig builds the UAPI configuration in the form upstream expects.
// Every key is in hex, not in the base64 form used by wg.conf.
func deviceConfig(cfg *config.Config) string {
	out := "replace_peers=true\n"
	for _, peer := range cfg.Peers {
		out += "public_key=" + hex.EncodeToString(peer.PublicKey[:]) + "\n"
		if peer.PresharedKey != (device.NoisePresharedKey{}) {
			out += "preshared_key=" + hex.EncodeToString(peer.PresharedKey[:]) + "\n"
		}
		if peer.Endpoint != "" {
			out += "endpoint=" + peer.Endpoint + "\n"
		}
		for _, ip := range splitList(peer.AllowedIPs) {
			out += "allowed_ip=" + ip + "\n"
		}
		out += "persistent_keepalive_interval=0\n"
	}
	return out
}

// splitList splits a comma separated list and drops empty entries.
func splitList(list string) []string {
	var out []string
	for _, entry := range strings.Split(list, ",") {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
