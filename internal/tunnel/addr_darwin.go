//go:build darwin

package tunnel

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"paepcke.de/yubiguard-go/internal/config"
)

// configure assigns the addresses, adds one route per allowed IP prefix and sets
// the DNS servers on every network service, the same way wg-quick does.
func configure(name string, cfg *config.Config) error {
	if err := run("ifconfig", name, "mtu", fmt.Sprint(cfg.MTU)); err != nil {
		return err
	}
	for _, raw := range cfg.Address {
		if err := addAddress(name, raw); err != nil {
			return fmt.Errorf("address %q: %w", raw, err)
		}
	}
	if err := run("ifconfig", name, "up"); err != nil {
		return err
	}
	for _, peer := range cfg.Peers {
		for _, prefix := range splitList(peer.AllowedIPs) {
			family := "-inet"
			if strings.Contains(prefix, ":") {
				family = "-inet6"
			}
			if err := run("route", "-q", "-n", "add", family, prefix, "-interface", name); err != nil {
				return fmt.Errorf("allowed IP %q: %w", prefix, err)
			}
		}
	}
	for _, server := range cfg.DNS {
		if err := setDNS(server); err != nil {
			return fmt.Errorf("DNS server %q: %w", server, err)
		}
	}
	return nil
}

// teardown clears the DNS servers, removes the routes and takes the interface down.
func teardown(name string, cfg *config.Config) error {
	if len(cfg.DNS) > 0 {
		_ = setDNS("empty")
	}
	for _, peer := range cfg.Peers {
		for _, prefix := range splitList(peer.AllowedIPs) {
			_ = run("route", "-q", "-n", "delete", prefix, "-interface", name)
		}
	}
	return run("ifconfig", name, "down")
}

// addAddress assigns one address. IPv4 takes the address without its suffix as
// a second argument, IPv6 does not.
func addAddress(name, raw string) error {
	if strings.Contains(raw, ":") {
		return run("ifconfig", name, "inet6", raw, "alias")
	}
	ip, _, err := net.ParseCIDR(raw)
	if err != nil {
		return fmt.Errorf("not an address with a prefix length")
	}
	return run("ifconfig", name, "inet", raw, ip.String(), "alias")
}

// setDNS sets the DNS servers on every network service. An argument of "empty"
// clears them.
func setDNS(server string) error {
	services, err := networkServices()
	if err != nil {
		return err
	}
	for _, service := range services {
		if err := run("networksetup", "-setdnsservers", service, server); err != nil {
			return err
		}
	}
	return nil
}

// networkServices lists every network service. The first output line is a header.
func networkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, fmt.Errorf("listing network services: %w", err)
	}
	var services []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n")[1:] {
		if service := strings.TrimSpace(line); service != "" {
			services = append(services, service)
		}
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("no network service found")
	}
	return services, nil
}

// run executes a system command with its arguments, without a shell.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
