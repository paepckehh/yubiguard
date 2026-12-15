package config

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paepcke.de/yubiguard/third_party/wireguard/device"
)

var cardKey = [32]byte{1, 2, 3, 4, 5}

func keyRef() string { return KeyRef(cardKey) }

func peerKey() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(key)
}

const sealedPeer = "[Peer]\nPublicKey = " + "KEY\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.1:51820\nPresharedKey = " + SealedPSK + "\n"

func parseBody(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Parse(path)
}

func TestParse(t *testing.T) {
	t.Parallel()
	body := "[Interface]\n# comment ; note\nPrivateKey = " + keyRef() + "\nAddress = 10.9.0.2/32\nMTU = 1300\nDNS = 10.9.0.1, 10.9.0.2\n\n" +
		strings.ReplaceAll(sealedPeer, "KEY", peerKey())
	cfg, err := parseBody(t, body)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CardPublicKey != cardKey {
		t.Errorf("card key = %x, want %x", cfg.CardPublicKey, cardKey)
	}
	if len(cfg.Address) != 1 || len(cfg.DNS) != 1 || cfg.MTU != 1300 {
		t.Errorf("address %v dns %v mtu %d", cfg.Address, cfg.DNS, cfg.MTU)
	}
	if len(cfg.Peers) != 1 || !cfg.Peers[0].SealedPSK || cfg.Peers[0].Endpoint != "203.0.113.1:51820" {
		t.Errorf("peers = %+v", cfg.Peers)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want error
	}{
		{"no key reference", "[Interface]\nPrivateKey = " + peerKey() + "\n[Peer]\nPublicKey = " + peerKey() + "\n", ErrNoKeyRef},
		{"short reference", "[Interface]\nPrivateKey = " + KeyRefPrefix + "AAAA\n[Peer]\nPublicKey = " + peerKey() + "\n", ErrBadKeyRef},
		{"no peer section", "[Interface]\nPrivateKey = " + keyRef() + "\n", nil},
		{"missing equals", "[Interface]\nPrivateKey\n", nil},
		{"bad mtu", "[Interface]\nPrivateKey = " + keyRef() + "\nMTU = 99\n[Peer]\nPublicKey = " + peerKey() + "\n", nil},
		{"bad peer key", "[Interface]\nPrivateKey = " + keyRef() + "\n[Peer]\nPublicKey = nope\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseBody(t, tc.body)
			if err == nil {
				t.Fatal("Parse succeeded, want an error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRewrite(t *testing.T) {
	t.Parallel()
	body := "[Interface]\n# keep me\nPrivateKey = " + keyRef() + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + peerKey() + "\nPresharedKey = " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
	cfg, err := parseBody(t, body)
	if err != nil {
		t.Fatal(err)
	}
	newRef := KeyRef([32]byte{9})
	if err := Rewrite(cfg, []Change{{Line: cfg.Find("Interface", "PrivateKey")[0].Line, Value: newRef}}); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(body, keyRef(), newRef, 1)
	got, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("rewritten file differs:\n got %q\nwant %q", got, want)
	}
}

func TestPlainPSKs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		psk  string
		want int
	}{
		{"plain key is listed", base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...)), 1},
		{"sealed marker is not", SealedPSK, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := parseBody(t, "[Interface]\nPrivateKey = "+keyRef()+"\n[Peer]\nPublicKey = "+peerKey()+"\nPresharedKey = "+tc.psk+"\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(cfg.PlainPSKs()); got != tc.want {
				t.Errorf("PlainPSKs = %d, want %d", got, tc.want)
			}
			if tc.want == 1 && cfg.Peers[0].PlainPSK == (device.NoisePresharedKey{}) {
				t.Error("plain preshared key was not decoded")
			}
		})
	}
}

// A PresharedKey line may come before the PublicKey of its peer.
func TestParsePSKBeforePublicKey(t *testing.T) {
	t.Parallel()
	cfg, err := parseBody(t, "[Interface]\nPrivateKey = "+keyRef()+"\n[Peer]\nPresharedKey = "+SealedPSK+"\nPublicKey = "+peerKey()+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Peers) != 1 || !cfg.Peers[0].SealedPSK {
		t.Errorf("peers = %+v", cfg.Peers)
	}
	other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))
	if cfg, err = parseBody(t, "[Interface]\nPrivateKey = "+keyRef()+"\n[Peer]\nPresharedKey = "+SealedPSK+"\nPublicKey = "+peerKey()+"\n"+
		"[Peer]\nPresharedKey = "+peerKey()+"\nPublicKey = "+other+"\n"); err != nil {
		t.Fatal(err)
	}
	want := device.NoisePublicKey{}
	for i := range want {
		want[i] = 'z'
	}
	if len(cfg.Peers) != 2 || !cfg.Peers[0].SealedPSK || cfg.Peers[1].SealedPSK || cfg.Peers[1].PublicKey != want ||
		cfg.Peers[1].PlainPSK == (device.NoisePresharedKey{}) {
		t.Errorf("peers = %+v", cfg.Peers)
	}
}

// Enroll replaces the PrivateKey of a stock config, so that file has to parse.
func TestParseForEnroll(t *testing.T) {
	t.Parallel()
	body := "[Interface]\nPrivateKey = " + peerKey() + "\n[Peer]\nPublicKey = " + peerKey() + "\n"
	if _, err := parseBody(t, body); !errors.Is(err, ErrNoKeyRef) {
		t.Errorf("Parse err = %v, want %v", err, ErrNoKeyRef)
	}
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseForEnroll(path)
	if err != nil || cfg.CardPublicKey != ([32]byte{}) || len(cfg.Peers) != 1 {
		t.Errorf("ParseForEnroll cfg = %+v, err = %v", cfg, err)
	}
}
