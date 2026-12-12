package yubikey

import (
	"crypto/ecdh"

	"paepcke.de/yubiguard-go/internal/store"
)

// Session is the interface key of one running tunnel. One touch unlocks it from
// the card and no handshake needs the card again. The key lives only in process
// memory and is never written anywhere: the program asks the kernel to keep it
// in RAM so that it cannot be swapped to disk, and Close removes it.
type Session struct {
	key    []byte
	pub    [32]byte
	pinned bool
}

// Unlock performs the one card key exchange of a session. The user has to touch
// the key once. It returns the interface key and the seeds of the sealed store,
// which come from the same key exchange.
func Unlock(key Key) (*Session, store.Seeds, error) {
	root, err := key.SharedSecret(labelPoint())
	if err != nil {
		return nil, store.Seeds{}, err
	}
	seeds, err := store.DeriveSeeds(root)
	clear(root[:])
	if err != nil {
		return nil, store.Seeds{}, err
	}
	session, err := newSession(seeds.Interface)
	clear(seeds.Interface)
	if err != nil {
		return nil, store.Seeds{}, err
	}
	return session, seeds, nil
}

// newSession moves a private key into a buffer of its own, so that the caller
// can clear the slice the key arrived in.
func newSession(private []byte) (*Session, error) {
	pub, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	session := &Session{key: make([]byte, len(private))}
	copy(session.key, private)
	session.pinned = lockMemory(session.key) == nil
	copy(session.pub[:], pub.PublicKey().Bytes())
	return session, nil
}

// Pinned reports whether the kernel keeps the key in RAM. When it does not, a
// swap file could write the key to disk while the tunnel runs.
func (s *Session) Pinned() bool { return s.pinned }

// PublicKey implements Key. This is the public key the server knows.
func (s *Session) PublicKey() [32]byte { return s.pub }

// SharedSecret implements Key.
func (s *Session) SharedSecret(peer [32]byte) ([32]byte, error) {
	private, err := ecdh.X25519().NewPrivateKey(s.key)
	if err != nil {
		return [32]byte{}, err
	}
	return sharedSecret(private, peer)
}

// Close removes the key from memory. The session must not be used afterwards.
func (s *Session) Close() { clear(s.key) }
