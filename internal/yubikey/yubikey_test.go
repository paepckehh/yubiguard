package yubikey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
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

// A card rejects a peer key that is not a point on Curve25519 with 6a80 and
// never asks for a touch, so the label point has to be one. The plain hash it
// was derived from before is not.
func TestLabelPointIsOnCurve(t *testing.T) {
	t.Parallel()
	if got := fmt.Sprintf("%x", labelPoint()); got != "35c48e8ba43f3c83fd56ecef6aef2df037d23fdc57e352dba9d99d2479961d67" {
		t.Errorf("label point = %s", got)
	}
	point := labelPoint()
	if !onCurve(point) {
		t.Error("label point is not a point on Curve25519")
	}
	plain := sha256.Sum256([]byte("yubiguard/v1/seed-point"))
	if onCurve(plain) {
		t.Error("the curve check accepted the hash that the card rejects")
	}
}
