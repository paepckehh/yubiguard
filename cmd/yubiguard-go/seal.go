package main

import (
	"encoding/base64"
	"errors"
	"fmt"

	"paepcke.de/yubiguard-go/internal/config"
	"paepcke.de/yubiguard-go/internal/store"
	"paepcke.de/yubiguard-go/internal/yubikey"
)

// seal moves the plaintext preshared keys of the config into the sealed store
// and replaces each of their lines with the sealed marker. The store is bound to
// the key on the YubiKey, so it must run after enroll.
func seal(args []string) error {
	f, err := parse("seal", args)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(f.config)
	if err != nil {
		return err
	}
	if len(cfg.PlainPSKs()) == 0 {
		return errors.New("the config holds no plaintext preshared key to seal")
	}
	card, err := yubikey.Open("")
	if err != nil {
		return err
	}
	defer card.Close()
	if card.PublicKey() != cfg.CardPublicKey {
		return errors.New("the YubiKey holds a different key than the config names")
	}
	fmt.Println("Touch the YubiKey now to seal the preshared keys")
	_, seeds, err := yubikey.Unlock(card)
	if err != nil {
		return err
	}

	// Walk the entries so that each key is tied to the line it was read from.
	peer := -1
	secrets := map[string][32]byte{}
	var changes []config.Change
	for _, e := range cfg.Entries {
		switch {
		case e.Section != "Peer":
			continue
		case e.Key == "PublicKey":
			peer++
		case e.Key == "PresharedKey" && peer >= 0:
			p := cfg.Peers[peer]
			secrets[base64.StdEncoding.EncodeToString(p.PublicKey[:])] = [32]byte(p.PlainPSK)
			changes = append(changes, config.Change{Line: e.Line, Value: config.SealedPSK})
		}
	}
	if err := store.Seal(config.StoreFile(f.config), cfg.CardPublicKey, secrets, seeds); err != nil {
		return err
	}
	if err := config.Rewrite(cfg, changes); err != nil {
		return err
	}
	fmt.Printf("sealed %d preshared key(s) into %s\n", len(secrets), config.StoreFile(f.config))
	return nil
}
