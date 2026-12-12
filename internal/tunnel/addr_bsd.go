//go:build freebsd || openbsd

package tunnel

import (
	"fmt"
	"os/exec"
	"strings"

	"paepcke.de/yubiguard-go/internal/config"
)

// configure sets the MTU, assigns the addresses, brings the interface up and
// adds one route per allowed IP prefix. DNS is not configured on BSD.
func configure(name string, cfg *config.Config) error {
	if err := run("ifconfig", name, "mtu", fmt.Sprint(cfg.MTU)); err != nil {
		return err
	}
	for _, raw := range cfg.Address {
		family := "inet"
		if strings.Contains(raw, ":") {
			family = "inet6"
		}
		if err := run("ifconfig", name, family, raw, "alias"); err != nil {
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
	return nil
}

// teardown removes the routes and takes the interface down.
func teardown(name string, cfg *config.Config) error {
	for _, peer := range cfg.Peers {
		for _, prefix := range splitList(peer.AllowedIPs) {
			_ = run("route", "-q", "-n", "delete", prefix, "-interface", name)
		}
	}
	return run("ifconfig", name, "down")
}

// run executes a system command with its arguments, without a shell.
func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
