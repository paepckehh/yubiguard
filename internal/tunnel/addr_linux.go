//go:build linux

package tunnel

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"github.com/vishvananda/netlink"

	"paepcke.de/yubiguard-go/internal/config"
)

// configure assigns the addresses and adds one route per allowed IP prefix.
func configure(name string, cfg *config.Config) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
		return err
	}
	for _, raw := range cfg.Address {
		addr, err := netlink.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("address %q: %w", raw, err)
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("address %q: %w", raw, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	for _, peer := range cfg.Peers {
		for _, prefix := range splitList(peer.AllowedIPs) {
			if err := addRoute(link, prefix); err != nil {
				return fmt.Errorf("allowed IP %q: %w", prefix, err)
			}
		}
	}
	return setDNS(name, cfg.DNS)
}

// teardown removes the addresses and the DNS entry. Routes on the link are
// removed with it.
func teardown(name string, cfg *config.Config) error {
	if len(cfg.DNS) > 0 {
		_ = exec.Command("resolvconf", "-d", name, "-f").Run()
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil // the link is already gone
	}
	for _, raw := range cfg.Address {
		addr, err := netlink.ParseAddr(raw)
		if err != nil {
			continue
		}
		_ = netlink.AddrDel(link, addr)
	}
	return nil
}

func addRoute(link netlink.Link, prefix string) error {
	_, dst, err := net.ParseCIDR(prefix)
	if err != nil {
		return fmt.Errorf("not a prefix: %w", err)
	}
	return netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       dst,
		Scope:     netlink.SCOPE_LINK,
	})
}

// setDNS hands the name servers to the system resolver, one line each.
func setDNS(name string, servers []string) error {
	if len(servers) == 0 {
		return nil
	}
	var lines strings.Builder
	for _, server := range servers {
		lines.WriteString("nameserver " + server + "\n")
	}
	cmd := exec.Command("resolvconf", "-a", name, "-m", "0", "-x")
	cmd.Stdin = strings.NewReader(lines.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("resolvconf failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
