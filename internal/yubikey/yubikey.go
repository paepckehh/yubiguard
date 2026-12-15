// Package yubikey unlocks the WireGuard interface key with a YubiKey.
//
// The card holds an X25519 key that never leaves it. One touch at the start of
// a session lets the card perform one key exchange, and the interface key is
// derived from its result. The key then lives in the memory of the running
// tunnel until it stops. No handshake needs the card again.
package yubikey

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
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

// sharedSecret computes the X25519 result for a private key and a peer public
// key. A low-order peer key is rejected instead of returning a silent zero.
func sharedSecret(private *ecdh.PrivateKey, peer [32]byte) ([32]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return [32]byte{}, err
	}
	secret, err := private.ECDH(public)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], secret)
	return out, nil
}

var (
	// ErrTouchTimeout means the user did not touch the key in time.
	ErrTouchTimeout = errors.New("no touch on the YubiKey")
	// ErrWrongCard means the card holds a different key than the config names.
	ErrWrongCard = errors.New("the YubiKey holds a different key than the config names")
)

// labelPoint is a fixed public key with no known private counterpart, the first
// hash in a row that is a real point on the curve. A key exchange with it yields
// the card specific root of the session key and of the sealed store.
func labelPoint() [32]byte {
	for counter := 0; ; counter++ {
		point := sha256.Sum256(append([]byte("yubiguard/v1/seed-point"), byte(counter)))
		if onCurve(point) {
			return point
		}
	}
}

var curve25519Prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// onCurve reports whether a peer key is a point on Curve25519. A card rejects
// any other key with 6a80 before it asks for a touch, while Go's X25519 accepts it.
func onCurve(peer [32]byte) bool {
	encoded := append([]byte(nil), peer[:]...)
	slices.Reverse(encoded) // X25519 keys are encoded little-endian
	u := new(big.Int).SetBytes(encoded)
	if u.Cmp(curve25519Prime) >= 0 {
		return false
	}
	uSquared := new(big.Int).Exp(u, big.NewInt(2), curve25519Prime)
	// A point with the coordinate u exists when v^2 = u^3 + 486662u^2 + u has a
	// solution, that is, when the right side is a square.
	right := new(big.Int).Mul(uSquared, u)
	right.Add(right, new(big.Int).Mul(big.NewInt(486662), uSquared))
	right.Add(right, u)
	right.Mod(right, curve25519Prime)
	if right.Sign() == 0 {
		return false
	}
	return new(big.Int).Exp(right, new(big.Int).Rsh(curve25519Prime, 1), curve25519Prime).Cmp(big.NewInt(1)) == 0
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
	return sharedSecret(s.private, peer)
}
