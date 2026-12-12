package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"paepcke.de/yubiguard-go/internal/yubikey"
)

// A client whose static key lives on a token must complete a real WireGuard
// handshake with a stock device, in both directions, with no private key in
// memory. The token is the software stand-in, so the call count shows the
// handshake really went through the external key path.
func TestHandshakeThroughExternalKey(t *testing.T) {
	t.Parallel()

	clientKey, err := yubikey.NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var mu sync.Mutex
	var requested []string
	dh := func(peer device.NoisePublicKey) ([32]byte, error) {
		calls.Add(1)
		mu.Lock()
		requested = append(requested, hex.EncodeToString(peer[:4]))
		mu.Unlock()
		return clientKey.SharedSecret([32]byte(peer))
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
	clientPub := clientKey.PublicKey()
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
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("packet from client did not arrive, key calls: %d, peer keys requested: %v", calls.Load(), requested)
	}
	initiatorCalls := calls.Load()
	if initiatorCalls == 0 {
		t.Fatal("handshake did not use the external key")
	}

	// server to client: the client answers as the responder
	go func() {
		serverTUN.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
	}()
	if !receive(clientTUN.Inbound) {
		t.Fatalf("packet from server did not arrive, responder handshake failed, key calls so far: %d", calls.Load())
	}
	t.Logf("external key calls: %d", calls.Load())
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
