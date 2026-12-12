// Package yubikey holds the WireGuard interface key on a YubiKey.
//
// The X25519 key is generated inside the PIV application of the card and is
// never exported. Every WireGuard handshake needs one Diffie-Hellman result,
// and the card computes it. With the touch policy set to "always", each
// operation waits until the user touches the key.
package yubikey

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"paepcke.de/yubiguard-go/internal/store"
)

// Key is a static WireGuard key whose private part lives on a hardware token.
type Key interface {
	// PublicKey is the only part of the key that ever leaves the token.
	PublicKey() [32]byte
	// SharedSecret computes the X25519 result for the static key and a peer
	// public key. The peer key is attacker controlled, so it must not be
	// trusted to be a valid curve point.
	SharedSecret(peer [32]byte) ([32]byte, error)
}

var (
	// ErrTouchTimeout means the user did not touch the key in time.
	ErrTouchTimeout = errors.New("no touch on the YubiKey")
	// ErrWrongCard means the card holds a different key than the config names.
	ErrWrongCard = errors.New("the YubiKey holds a different key than the config names")
)

// labelPoint is a fixed public key with no known private counterpart. A key
// exchange with it yields a card specific seed for the sealed store.
func labelPoint() [32]byte {
	return sha256.Sum256([]byte("yubiguard/v1/seed-point"))
}

// StoreSeeds performs the one card key exchange that the sealed store needs and
// returns the two key seeds derived from it. The user has to touch the key.
func StoreSeeds(key Key) (store.Seeds, error) {
	secret, err := key.SharedSecret(labelPoint())
	if err != nil {
		return store.Seeds{}, err
	}
	return store.DeriveSeeds(secret)
}

// Software is a Key that keeps its private key in memory. It is used by unit
// tests and as a reference in the hardware test. It is never used for a tunnel.
type Software struct {
	private *ecdh.PrivateKey
}

// NewSoftware generates a random in-memory key.
func NewSoftware() (*Software, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Software{private: private}, nil
}

// PublicKey implements Key.
func (s *Software) PublicKey() [32]byte {
	var pub [32]byte
	copy(pub[:], s.private.PublicKey().Bytes())
	return pub
}

// SharedSecret implements Key.
func (s *Software) SharedSecret(peer [32]byte) ([32]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return [32]byte{}, err
	}
	secret, err := s.private.ECDH(public)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], secret)
	return out, nil
}
