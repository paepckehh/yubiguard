package yubikey

import (
	"crypto/ecdh"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

// Slot is the PIV slot that holds the WireGuard key. The key-management slot
// is used so that a login certificate in the authentication slot stays untouched.
var Slot = piv.SlotKeyManagement

// ErrNoCard means no YubiKey could be opened.
var ErrNoCard = errors.New("no YubiKey found")

// Card is the WireGuard key on a real YubiKey.
type Card struct {
	yk   *piv.YubiKey
	auth piv.KeyAuth
	priv *piv.X25519PrivateKey
	pub  [32]byte
}

// Open connects to the first YubiKey it finds. An empty pin means no PIN.
func Open(pin string) (*Card, error) {
	cards, err := piv.Cards()
	if err != nil {
		return nil, fmt.Errorf("listing smart cards: %w", err)
	}
	for _, name := range cards {
		yk, err := piv.Open(name)
		if err != nil {
			continue
		}
		card := &Card{yk: yk, auth: piv.KeyAuth{PIN: pin}}
		card.pub, err = slotPublicKey(yk)
		if err != nil {
			yk.Close()
			return nil, err
		}
		return card, nil
	}
	return nil, ErrNoCard
}

// Close releases the card.
func (c *Card) Close() error { return c.yk.Close() }

// PublicKey implements Key.
func (c *Card) PublicKey() [32]byte { return c.pub }

// SharedSecret implements Key. It blocks until the user touches the card.
func (c *Card) SharedSecret(peer [32]byte) ([32]byte, error) {
	if c.priv == nil {
		own, err := ecdh.X25519().NewPublicKey(c.pub[:])
		if err != nil {
			return [32]byte{}, err
		}
		priv, err := c.yk.PrivateKey(Slot, own, c.auth)
		if err != nil {
			return [32]byte{}, fmt.Errorf("opening the key on the YubiKey: %w", err)
		}
		c.priv, _ = priv.(*piv.X25519PrivateKey)
	}
	public, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return [32]byte{}, err
	}
	secret, err := c.priv.ECDH(public)
	if err != nil {
		return [32]byte{}, fmt.Errorf("YubiKey key exchange, touch the key: %w", err)
	}
	var out [32]byte
	copy(out[:], secret)
	return out, nil
}

// Generate creates a new X25519 key on the card and returns its public key. It
// overwrites whatever the slot held before. Every later use needs a touch.
func Generate(pin string) ([32]byte, error) {
	yk, err := Open("")
	if err != nil {
		return [32]byte{}, err
	}
	defer yk.Close()
	pinPolicy := piv.PINPolicyNever
	if pin != "" {
		pinPolicy = piv.PINPolicyAlways
	}
	pub, err := yk.yk.GenerateKey(piv.DefaultManagementKey, Slot, piv.Key{
		Algorithm:   piv.AlgorithmX25519,
		PINPolicy:   pinPolicy,
		TouchPolicy: piv.TouchPolicyAlways,
	})
	if err != nil {
		return [32]byte{}, fmt.Errorf("generating the key on the YubiKey: %w", err)
	}
	cardPub, ok := pub.(*ecdh.PublicKey)
	if !ok {
		return [32]byte{}, errors.New("the YubiKey returned no X25519 public key")
	}
	var out [32]byte
	copy(out[:], cardPub.Bytes())
	return out, nil
}

func slotPublicKey(yk *piv.YubiKey) ([32]byte, error) {
	info, err := yk.KeyInfo(Slot)
	if err != nil {
		return [32]byte{}, fmt.Errorf("reading slot 9d: %w", err)
	}
	pub, ok := info.PublicKey.(*ecdh.PublicKey)
	if !ok || pub.Curve() != ecdh.X25519() {
		return [32]byte{}, errors.New("slot 9d holds no X25519 key, run enroll first")
	}
	var out [32]byte
	copy(out[:], pub.Bytes())
	return out, nil
}
