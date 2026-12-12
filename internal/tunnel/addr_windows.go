//go:build windows

package tunnel

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"paepcke.de/yubiguard-go/internal/config"
)

// configure assigns the addresses, adds one route per allowed IP prefix and
// sets the DNS servers. Addresses and routes leave with the adapter when the
// tunnel closes, so only DNS has to be undone.
func configure(name string, cfg *config.Config) error {
	for _, raw := range cfg.Address {
		if err := setAddress(name, raw); err != nil {
			return err
		}
	}
	for _, peer := range cfg.Peers {
		for _, prefix := range splitList(peer.AllowedIPs) {
			if err := run("netsh", "interface", familyOf(prefix), "add", "route",
				"prefix="+prefix, "interface="+name); err != nil {
				return fmt.Errorf("allowed IP %q: %w", prefix, err)
			}
		}
	}
	for _, server := range cfg.DNS {
		if err := run("netsh", "interface", familyOf(server), "set", "dnsservers",
			"name="+name, "source=static", "address="+server); err != nil {
			return fmt.Errorf("DNS server %q: %w", server, err)
		}
	}
	return nil
}

// teardown resets DNS to automatic on every family that had a server set.
func teardown(name string, cfg *config.Config) error {
	var err error
	for _, family := range []string{"ipv4", "ipv6"} {
		if hasFamily(cfg.DNS, family) {
			err = run("netsh", "interface", family, "set", "dnsservers", "name="+name, "source=dhcp")
		}
	}
	return err
}

// setAddress assigns one address. The IPv4 command takes a mask and a source,
// the IPv6 command takes neither.
func setAddress(name, raw string) error {
	ip, ipnet, err := net.ParseCIDR(raw)
	if err != nil {
		return fmt.Errorf("address %q: %w", raw, err)
	}
	if ip.To4() != nil {
		return run("netsh", "interface", "ipv4", "set", "address", "name="+name,
			"source=static", "address="+ip.String(), "mask="+net.IP(ipnet.Mask).String())
	}
	return run("netsh", "interface", "ipv6", "set", "address", "interface="+name,
		"address="+ip.String(), "store=active")
}

// familyOf returns the netsh family of an address or prefix.
func familyOf(s string) string {
	if strings.Contains(s, ":") {
		return "ipv6"
	}
	return "ipv4"
}

func hasFamily(servers []string, family string) bool {
	for _, server := range servers {
		if familyOf(server) == family {
			return true
		}
	}
	return false
}

// run executes a system command with its arguments, without a shell.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
