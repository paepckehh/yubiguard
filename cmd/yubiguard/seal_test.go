package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"paepcke.de/yubiguard/internal/config"
)

func sealConfig(t *testing.T, body string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte("[Interface]\nPrivateKey = "+config.KeyRef([32]byte{5})+"\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func keyLine(b byte) string {
	return base64.StdEncoding.EncodeToString(append([]byte{b}, make([]byte, 31)...))
}

func nameOf(key [32]byte) string {
	return base64.StdEncoding.EncodeToString(key[:])
}

// A peer that is sealed already must keep its key and must not be written
// over with an empty one when another peer is sealed later.
func TestSealPlanKeepsSealedPeers(t *testing.T) {
	t.Parallel()
	want := [32]byte{7}
	cfg := sealConfig(t, "[Peer]\nPublicKey = "+keyLine(1)+"\nPresharedKey = "+config.SealedPSK+"\n"+
		"[Peer]\nPublicKey = "+keyLine(2)+"\nPresharedKey = "+keyLine(7)+"\n")
	secrets, changes := sealPlan(cfg)
	if secrets[nameOf([32]byte{2})] != want {
		t.Errorf("psk = %x, want %x", secrets[nameOf([32]byte{2})], want)
	}
	if len(changes) != 1 || changes[0].Line != 8 {
		t.Errorf("changes = %+v, want only line 8", changes)
	}
}

func TestSealPlanPSKBeforePublicKey(t *testing.T) {
	t.Parallel()
	cfg := sealConfig(t, "[Peer]\nAllowedIPs = 0.0.0.0/0\nPresharedKey = "+keyLine(3)+"\nPublicKey = "+keyLine(4)+"\n")
	secrets, changes := sealPlan(cfg)
	if secrets[nameOf([32]byte{4})] != ([32]byte{3}) || len(changes) != 1 || changes[0].Line != 5 {
		t.Errorf("secrets = %x, changes = %+v", secrets, changes)
	}
}

// A PresharedKey that ends a peer belongs to that peer, not to the next one.
func TestSealPlanPSKBeforeNextPeer(t *testing.T) {
	t.Parallel()
	cfg := sealConfig(t, "[Peer]\nPublicKey = "+keyLine(1)+"\nAllowedIPs = 10.0.0.0/24\nPresharedKey = "+keyLine(5)+"\n"+
		"[Peer]\nPublicKey = "+keyLine(2)+"\nAllowedIPs = 10.0.1.0/24\n")
	secrets, changes := sealPlan(cfg)
	if secrets[nameOf([32]byte{1})] != ([32]byte{5}) || secrets[nameOf([32]byte{2})] != ([32]byte{}) {
		t.Errorf("secrets = %x", secrets)
	}
	if len(changes) != 1 || changes[0].Line != 6 {
		t.Errorf("changes = %+v, want only line 6", changes)
	}
}
