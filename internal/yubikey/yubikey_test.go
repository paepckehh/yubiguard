package yubikey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// Software keys must behave exactly like a card: same public key bytes and the
// same shared secret as Go's own X25519.
func TestSoftwareMatchesGoX25519(t *testing.T) {
	t.Parallel()
	key, err := NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var peerPub [32]byte
	copy(peerPub[:], peer.PublicKey().Bytes())
	got, err := key.SharedSecret(peerPub)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(peerPublicKey(t, key.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:], want) {
		t.Errorf("shared secret differs from Go's X25519")
	}
	if key.PublicKey() == ([32]byte{}) {
		t.Errorf("public key is zero")
	}
}

func peerPublicKey(t *testing.T, pub [32]byte) *ecdh.PublicKey {
	t.Helper()
	public, err := ecdh.X25519().NewPublicKey(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	return public
}

// The WireGuard peer key is never taken from a trusted source during a
// handshake, so a low-order point must not panic or return a silent zero.
func TestSoftwareRejectsZeroOutput(t *testing.T) {
	t.Parallel()
	key, err := NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.SharedSecret([32]byte{}); err == nil {
		t.Fatal("SharedSecret accepted an all-zero peer key")
	}
}

func TestLabelPointIsFixed(t *testing.T) {
	t.Parallel()
	if labelPoint() != labelPoint() {
		t.Fatal("label point is not deterministic")
	}
}
