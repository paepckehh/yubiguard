package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"paepcke.de/yubiguard/internal/config"
	"paepcke.de/yubiguard/internal/store"
	"paepcke.de/yubiguard/internal/yubikey"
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
	info, err := chooseCard(cfg.CardPublicKey, os.Stdin)
	if err != nil {
		return err
	}
	card, err := yubikey.Open(f.pin, info.Reader)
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

	// A PresharedKey line may come before the PublicKey of its peer, so the
	// key is stored once the peer is known. Keys that are sealed already keep
	// their store entry, so a later seal that adds a peer does not drop them.
	path := config.StoreFile(f.config)
	secrets, changes := sealPlan(cfg)
	if old, err := store.Open(path, cfg.CardPublicKey, seeds); err == nil {
		for name, psk := range old {
			if _, plain := secrets[name]; !plain {
				secrets[name] = psk
			}
		}
	}
	if err := store.Seal(path, cfg.CardPublicKey, secrets, seeds); err != nil {
		return err
	}
	if err := config.Rewrite(cfg, changes); err != nil {
		return err
	}
	fmt.Printf("sealed %d preshared key(s) into %s\n", len(changes), path)
	return nil
}

// sealPlan lists the plaintext preshared keys under the name of their peer and
// the lines to replace with the sealed marker.
func sealPlan(cfg *config.Config) (map[string][32]byte, []config.Change) {
	var (
		secrets = map[string][32]byte{}
		changes []config.Change
		pending []config.Entry
		peer    = -1
	)
	store := func(entries []config.Entry) {
		if peer < 0 || len(entries) == 0 {
			return
		}
		name := base64.StdEncoding.EncodeToString(cfg.Peers[peer].PublicKey[:])
		for _, e := range entries {
			raw, err := base64.StdEncoding.DecodeString(e.Value)
			if err != nil || len(raw) != 32 {
				continue
			}
			var psk [32]byte
			copy(psk[:], raw)
			secrets[name] = psk
			changes = append(changes, config.Change{Line: e.Line, Value: config.SealedPSK})
		}
	}
	for _, e := range cfg.Entries {
		switch {
		case e.Section != "Peer":
		case e.Key == "": // a new [Peer] section, so a pending key belongs to the peer before it
			store(pending)
			pending = nil
		case e.Key == "PublicKey":
			peer++
			store(pending)
			pending = nil
		case e.Key == "PresharedKey" && e.Value != config.SealedPSK:
			pending = append(pending, e)
		}
	}
	store(pending)
	return secrets, changes
}
