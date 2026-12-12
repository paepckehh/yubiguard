package yubikey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"paepcke.de/yubiguard-go/internal/store"
)

// countingKey is a card stand-in that counts its key exchanges. On a real card
// each one needs a touch.
type countingKey struct {
	*Software
	touches int
}

func (k *countingKey) SharedSecret(peer [32]byte) ([32]byte, error) {
	k.touches++
	return k.Software.SharedSecret(peer)
}

// unlock returns the card stand-in and the session it unlocked.
func unlock(t *testing.T) (*countingKey, *Session, store.Seeds) {
	t.Helper()
	key := &countingKey{}
	var err error
	if key.Software, err = NewSoftware(); err != nil {
		t.Fatal(err)
	}
	session, seeds, err := Unlock(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Close)
	return key, session, seeds
}

// The whole session is unlocked by a single card key exchange.
func TestUnlockNeedsOneTouch(t *testing.T) {
	t.Parallel()
	key, _, _ := unlock(t)
	if key.touches != 1 {
		t.Errorf("Unlock needed %d card key exchanges, want 1", key.touches)
	}
}

// Two sessions of the same card have the same key, so the server keeps its peer
// entry, and the seeds are the ones the store was sealed with.
func TestUnlockIsStable(t *testing.T) {
	t.Parallel()
	key, session, seeds := unlock(t)
	other, otherSeeds, err := Unlock(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	if other.PublicKey() != session.PublicKey() {
		t.Error("two sessions of one card got different public keys")
	}
	if !bytes.Equal(otherSeeds.KEM, seeds.KEM) || !bytes.Equal(otherSeeds.Sig, seeds.Sig) {
		t.Error("two sessions of one card got different store seeds")
	}
	if key.touches != 2 {
		t.Errorf("two sessions needed %d card key exchanges, want 2", key.touches)
	}
}

// The session key must behave exactly like a card: the same shared secret as
// Go's own X25519.
func TestSessionMatchesGoX25519(t *testing.T) {
	t.Parallel()
	_, session, _ := unlock(t)
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var peerPub [32]byte
	copy(peerPub[:], peer.PublicKey().Bytes())
	got, err := session.SharedSecret(peerPub)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(peerPublicKey(t, session.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:], want) {
		t.Error("shared secret differs from Go's X25519")
	}
}

// A low-order peer key must not return a silent zero.
func TestSessionRejectsZeroOutput(t *testing.T) {
	t.Parallel()
	_, session, _ := unlock(t)
	if _, err := session.SharedSecret([32]byte{}); err == nil {
		t.Fatal("SharedSecret accepted an all-zero peer key")
	}
}

// Close removes the key from memory.
func TestSessionCloseRemovesKey(t *testing.T) {
	t.Parallel()
	_, session, _ := unlock(t)
	session.Close()
	if !bytes.Equal(session.key, make([]byte, 32)) {
		t.Error("the session key is still in memory after Close")
	}
}
