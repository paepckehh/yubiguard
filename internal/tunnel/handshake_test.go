package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"paepcke.de/yubiguard/third_party/wireguard/conn/bindtest"
	"paepcke.de/yubiguard/third_party/wireguard/device"
	"paepcke.de/yubiguard/third_party/wireguard/tun/tuntest"

	"paepcke.de/yubiguard/internal/yubikey"
)

// A tunnel whose key was unlocked from a card with one card operation must
// complete real WireGuard handshakes with a stock device, in both directions,
// and the card is not used again: the handshakes below run on the session key
// alone.
func TestHandshakeThroughExternalKey(t *testing.T) {
	t.Parallel()

	cardKey, err := yubikey.NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	touchingKey := &touchingCard{Key: cardKey}
	session, _, err := yubikey.Unlock(touchingKey)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var calls atomic.Int32
	dh := func(peer device.NoisePublicKey) ([32]byte, error) {
		calls.Add(1)
		return session.SharedSecret([32]byte(peer))
	}

	clientTUN, serverTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	binds := bindtest.NewChannelBinds()
	client := device.NewDevice(clientTUN.TUN(), binds[0], device.NewLogger(device.LogLevelVerbose, "client "))
	defer client.Close()
	server := device.NewDevice(serverTUN.TUN(), binds[1], device.NewLogger(device.LogLevelVerbose, "server "))
	defer server.Close()

	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPub := session.PublicKey()
	serverPub := serverKey.PublicKey().Bytes()
	peer := func(public []byte, ip string) string {
		return "public_key=" + hex.EncodeToString(public) + "\nallowed_ip=" + ip + "\n"
	}
	serverConf := "private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\nlisten_port=0\n" +
		"replace_peers=true\n" + peer(clientPub[:], "10.0.0.1/32")
	if err := server.IpcSet(serverConf); err != nil {
		t.Fatal(err)
	}

	client.SetExternalStaticKey(device.NoisePublicKey(clientPub), dh)
	if err := client.IpcSet("replace_peers=true\n" + peer(serverPub, "10.0.0.2/32")); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	endpoint := func(public []byte) string {
		return "public_key=" + hex.EncodeToString(public) + "\nendpoint=127.0.0.1:1\n"
	}
	if err := client.IpcSet(endpoint(serverPub)); err != nil {
		t.Fatal(err)
	}
	if err := server.IpcSet(endpoint(clientPub[:])); err != nil {
		t.Fatal(err)
	}

	// client to server: the client is the handshake initiator
	go func() {
		clientTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"))
	}()
	if !receive(serverTUN.Inbound) {
		t.Fatalf("packet from client did not arrive, session key calls: %d", calls.Load())
	}
	if calls.Load() == 0 {
		t.Fatal("handshake did not use the session key")
	}

	// server to client: the client answers as the responder
	go func() {
		serverTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
	}()
	if !receive(clientTUN.Inbound) {
		t.Fatalf("packet from server did not arrive, responder handshake failed, key calls so far: %d", calls.Load())
	}
	t.Logf("session key calls: %d", calls.Load())
	if touchingKey.touches != 1 {
		t.Errorf("the card was used %d times for two handshakes, want once at the start", touchingKey.touches)
	}
}

// touchingCard counts the key exchanges of a card stand-in. On a real card
// each one needs a touch.
type touchingCard struct {
	yubikey.Key
	touches int
}

func (c *touchingCard) SharedSecret(peer [32]byte) ([32]byte, error) {
	c.touches++
	return c.Key.SharedSecret(peer)
}

// TestHandshakeWithInMemoryKey is the control for TestHandshakeThroughExternalKey.
// The wiring is the same, but the client uses an ordinary private key and no
// external key hook. If this passes and the other test fails, the fault is in
// the external key path and not in the test wiring.
func TestHandshakeWithInMemoryKey(t *testing.T) {
	t.Parallel()

	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTUN, serverTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	binds := bindtest.NewChannelBinds()
	client := device.NewDevice(clientTUN.TUN(), binds[0], device.NewLogger(device.LogLevelVerbose, "client-mem "))
	defer client.Close()
	server := device.NewDevice(serverTUN.TUN(), binds[1], device.NewLogger(device.LogLevelVerbose, "server-mem "))
	defer server.Close()

	line := func(public []byte, ip string) string {
		return "public_key=" + hex.EncodeToString(public) + "\nallowed_ip=" + ip + "\nendpoint=127.0.0.1:1\n"
	}
	if err := server.IpcSet("private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\nlisten_port=0\n" +
		"replace_peers=true\n" + line(clientKey.PublicKey().Bytes(), "10.0.0.1/32")); err != nil {
		t.Fatal(err)
	}
	if err := client.IpcSet("private_key=" + hex.EncodeToString(clientKey.Bytes()) + "\nreplace_peers=true\n" +
		line(serverKey.PublicKey().Bytes(), "10.0.0.2/32")); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}

	go func() {
		clientTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"))
	}()
	if !receive(serverTUN.Inbound) {
		t.Fatal("control failed: packet from client did not arrive")
	}
}

func receive(ch <-chan []byte) bool {
	select {
	case <-ch:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}
