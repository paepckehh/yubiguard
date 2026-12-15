package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"paepcke.de/yubiguard/internal/config"
	"paepcke.de/yubiguard/third_party/wireguard/device"
)

// A plaintext preshared key never reaches the device, so run must refuse it.
func TestRunRefusesPlaintextPSK(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "wg0.conf")
	body := "[Interface]\nPrivateKey = " + config.KeyRef([32]byte{1}) + "\n[Peer]\nPublicKey = " +
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)) + "\nPresharedKey = " +
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)) + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := start([]string{"-config", path}); !errors.Is(err, errPlainPSK) {
		t.Errorf("err = %v, want %v", err, errPlainPSK)
	}
}

func TestApplySealed(t *testing.T) {
	t.Parallel()
	peer := device.NoisePublicKey{7}
	name := base64.StdEncoding.EncodeToString(peer[:])
	cfg := &config.Config{Peers: []config.Peer{{PublicKey: peer, SealedPSK: true}}}
	want := [32]byte{9}
	if err := applySealed(cfg, map[string][32]byte{name: want}); err != nil || cfg.Peers[0].PresharedKey != device.NoisePresharedKey(want) {
		t.Errorf("err = %v, psk = %x", err, cfg.Peers[0].PresharedKey)
	}
	cfg.Peers[0].PresharedKey = device.NoisePresharedKey{}
	if err := applySealed(cfg, map[string][32]byte{}); err == nil {
		t.Error("a peer marked sealed got the all-zero key without an error")
	}
}

func TestParsePINFlag(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"run", "seal", "enroll"} {
		if _, err := parse(name, []string{"-config", "wg0.conf", "-pin"}); err == nil {
			t.Errorf("%s: -pin accepted without a terminal", name)
		}
	}
}
