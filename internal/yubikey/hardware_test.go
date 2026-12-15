//go:build yubikey

package yubikey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

// TestHardwareX25519 checks the card against Go's own X25519. It needs a real
// YubiKey with firmware 5.7 or later and writes a key to the key-management slot.
// Touch the key whenever it blinks.
//
//	go test -tags yubikey ./internal/yubikey -run TestHardware -v
func TestHardwareX25519(t *testing.T) {
	pub, err := Generate("", "")
	if err != nil {
		t.Fatalf("generating the key on the card: %v", err)
	}
	card, err := Open("", "")
	if err != nil {
		t.Fatalf("opening the card: %v", err)
	}
	defer card.Close()
	if card.PublicKey() != pub {
		t.Fatal("the public key read from the slot differs from the one Generate returned")
	}

	// A peer key that was not generated on the card proves the card does a real
	// key exchange and returns the raw shared secret.
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var peerPub [32]byte
	copy(peerPub[:], peer.PublicKey().Bytes())
	got, err := card.SharedSecret(peerPub)
	if err != nil {
		t.Fatalf("key exchange on the card: %v", err)
	}
	cardPub, err := ecdh.X25519().NewPublicKey(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(cardPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:], want) {
		t.Fatal("the card's shared secret differs from Go's X25519 result")
	}
}
