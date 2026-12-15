package tunnel

import (
	"encoding/hex"
	"strings"
	"testing"

	"paepcke.de/yubiguard/third_party/wireguard/device"

	"paepcke.de/yubiguard/internal/config"
)

func TestDeviceConfig(t *testing.T) {
	t.Parallel()
	peerKey := device.NoisePublicKey{1, 2, 3}
	psk := device.NoisePresharedKey{9, 9, 9}
	cfg := &config.Config{
		Peers: []config.Peer{{
			PublicKey:    peerKey,
			PresharedKey: psk,
			Endpoint:     "203.0.113.1:51820",
			AllowedIPs:   "0.0.0.0/0, ::/0",
		}},
	}
	got := deviceConfig(cfg)
	want := []string{
		"replace_peers=true",
		"public_key=" + hex.EncodeToString(peerKey[:]),
		"preshared_key=" + hex.EncodeToString(psk[:]),
		"endpoint=203.0.113.1:51820",
		"allowed_ip=0.0.0.0/0",
		"allowed_ip=::/0",
		"persistent_keepalive_interval=0",
	}
	for _, line := range want {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("device config is missing %q:\n%s", line, got)
		}
	}
}

func TestDeviceConfigWithoutPresharedKey(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Peers: []config.Peer{{PublicKey: device.NoisePublicKey{4}, AllowedIPs: "10.0.0.0/24"}}}
	got := deviceConfig(cfg)
	if strings.Contains(got, "preshared_key") {
		t.Errorf("a zero preshared key must not be sent:\n%s", got)
	}
}

func TestSplitList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want int
	}{
		{"single", "10.0.0.0/24", 1},
		{"two with spaces", "0.0.0.0/0, ::/0", 2},
		{"no spaces", "10.0.0.0/24,10.1.0.0/24", 2},
		{"empty entries dropped", "10.0.0.0/24,,", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := len(splitList(tc.in)); got != tc.want {
				t.Errorf("splitList(%q) returned %d entries, want %d", tc.in, got, tc.want)
			}
		})
	}
}
