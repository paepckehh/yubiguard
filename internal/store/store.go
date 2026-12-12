// Package store keeps secrets that cannot be stored in plaintext.
//
// Preshared keys are sealed with ML-KEM-768 and signed with the hash-based
// signature scheme from paepcke.de/sphincs. The same card key exchange also
// yields the seed of the interface key, which lives only in memory.
//
// All three seeds come from one card key exchange, so none of them is stored
// anywhere and opening the store always needs the card.
package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/json"
	"errors"
	"os"

	"paepcke.de/sphincs"
)

const (
	magic   = "YUBIGRD"
	version = 1
	// aadSize is the size of the header that the AES-GCM record is bound to.
	aadSize = len(magic) + 1 + 32
	// kemSeedSize is the seed length mlkem.NewDecapsulationKey768 accepts.
	kemSeedSize = 64
	// kemCTSize is the size of an ML-KEM-768 ciphertext.
	kemCTSize = 1088
	nonceSize = 12
)

var (
	// ErrBadFormat means the file is not a store of this version.
	ErrBadFormat = errors.New("store: malformed store")
	// ErrWrongCard means the store was sealed for another card's keys.
	ErrWrongCard = errors.New("store was sealed for a different card")
	// ErrTampered means the signature check failed.
	ErrTampered = errors.New("store integrity check failed")
)

// Seeds are the three key seeds derived from one card key exchange.
type Seeds struct {
	KEM       []byte // 64 bytes, seed of the ML-KEM-768 decapsulation key
	Sig       []byte // seed token of the sphincs signing key
	Interface []byte // 32 bytes, the WireGuard interface private key
}

// DeriveSeeds turns one card key exchange result into the three key seeds.
func DeriveSeeds(sharedSecret [32]byte) (Seeds, error) {
	iface, err := hkdfKey(sharedSecret[:], "yubiguard/v1/interface-key", 32)
	if err != nil {
		return Seeds{}, err
	}
	kem, err := hkdfKey(sharedSecret[:], "yubiguard/v1/mlkem768-seed", kemSeedSize)
	if err != nil {
		return Seeds{}, err
	}
	sig, err := hkdfKey(sharedSecret[:], "yubiguard/v1/sphincs-seed", sphincs.SeedTokenSize)
	if err != nil {
		return Seeds{}, err
	}
	return Seeds{KEM: kem, Sig: sig, Interface: iface}, nil
}

// Seal writes the store for a card public key.
func Seal(path string, cardKey [32]byte, secrets map[string][32]byte, seeds Seeds) error {
	dk, err := mlkem.NewDecapsulationKey768(seeds.KEM)
	if err != nil {
		return err
	}
	sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	header := make([]byte, 0, aadSize)
	header = append(header, magic...)
	header = append(header, version)
	header = append(header, cardKey[:]...)

	gcm, err := newGCM(sharedKey)
	if err != nil {
		return err
	}
	record := make([]byte, 0, aadSize+kemCTSize+nonceSize+len(plaintext)+16)
	record = append(record, header...)
	record = append(record, ciphertext...)
	record = append(record, nonce...)
	record = gcm.Seal(record, nonce, plaintext, header)
	sig := sphincs.Sign(signingKey(seeds.Sig), sha3.Sum512(record))
	return writeFile(path, append(record, sig[:]...))
}

// Open reads the store sealed for the card public key in it.
func Open(path string, cardKey [32]byte, seeds Seeds) (map[string][32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return open(data, cardKey, seeds)
}

func open(data []byte, cardKey [32]byte, seeds Seeds) (map[string][32]byte, error) {
	if len(data) < aadSize+kemCTSize+nonceSize+16+sphincs.SignatureSize {
		return nil, ErrBadFormat
	}
	record := data[:len(data)-sphincs.SignatureSize]
	var sig [sphincs.SignatureSize]byte
	copy(sig[:], data[len(record):])
	publicKey := verifyingKey(seeds.Sig)
	if !sphincs.Verify(publicKey, sha3.Sum512(record), sig) {
		return nil, ErrTampered
	}
	if !bytes.Equal(data[:aadSize], headerOf(cardKey)) {
		return nil, ErrWrongCard
	}
	dk, err := mlkem.NewDecapsulationKey768(seeds.KEM)
	if err != nil {
		return nil, err
	}
	sharedKey, err := dk.Decapsulate(data[aadSize : aadSize+kemCTSize])
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(sharedKey)
	if err != nil {
		return nil, err
	}
	start := aadSize + kemCTSize
	plaintext, err := gcm.Open(nil, record[start:start+nonceSize], record[start+nonceSize:], record[:aadSize])
	if err != nil {
		return nil, ErrWrongCard
	}
	var secrets map[string][32]byte
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return nil, ErrTampered
	}
	return secrets, nil
}

func headerOf(cardKey [32]byte) []byte {
	header := make([]byte, 0, aadSize)
	header = append(header, magic...)
	header = append(header, version)
	return append(header, cardKey[:]...)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// signingKey derives the deterministic sphincs signing key.
func signingKey(sigSeed []byte) [sphincs.PrivateKeySize]byte {
	_, privateKey := sphincs.GenerateKey(seed(sigSeed))
	return privateKey
}

func verifyingKey(sigSeed []byte) [sphincs.PublicKeySize]byte {
	publicKey, _ := sphincs.GenerateKey(seed(sigSeed))
	return publicKey
}

func hkdfKey(secret []byte, info string, size int) ([]byte, error) {
	return hkdf.Key(sha3.New256, secret, nil, info, size)
}

func seed(sigSeed []byte) [sphincs.SeedTokenSize]byte {
	var s [sphincs.SeedTokenSize]byte
	copy(s[:], sigSeed)
	return s
}

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
