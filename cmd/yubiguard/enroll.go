package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"paepcke.de/yubiguard/internal/config"
	"paepcke.de/yubiguard/internal/yubikey"
)

// enroll generates a key on the YubiKey and rewrites the config so that it
// refers to the card. The WireGuard key is derived from that key, so the public
// key printed here differs from the card's own public key. It has to be added
// as a peer on the server.
func enroll(args []string) error {
	f, err := parse("enroll", args)
	if err != nil {
		return err
	}
	cfg, err := config.ParseForEnroll(f.config)
	if err != nil {
		return err
	}
	if len(cfg.Find("Interface", "PrivateKey")) == 0 {
		return errors.New("the config has no PrivateKey line to replace")
	}
	if cfg.CardPublicKey != ([32]byte{}) {
		if !f.force {
			return errors.New("the config already refers to a key on a YubiKey, use -force to replace it")
		}
	}
	pin := ""
	if f.withPIN {
		if pin, err = promptPINTwice(); err != nil {
			return err
		}
	}
	info, err := chooseCard(cfg.CardPublicKey, os.Stdin)
	if err != nil {
		return err
	}
	pub, err := yubikey.Generate(pin, info.Reader)
	if err != nil {
		return err
	}
	card, err := yubikey.Open(pin, info.Reader)
	if err != nil {
		return err
	}
	defer card.Close()
	fmt.Println("Touch the YubiKey again to derive the public key of this card")
	session, _, err := yubikey.Unlock(card)
	if err != nil {
		return err
	}
	defer session.Close()
	iface := session.PublicKey()
	fmt.Printf("PublicKey: %s\n", base64.StdEncoding.EncodeToString(iface[:]))

	var line int
	for _, e := range cfg.Entries {
		if e.Section == "Interface" && e.Key == "PrivateKey" {
			line = e.Line
		}
	}
	return config.Rewrite(cfg, []config.Change{{Line: line, Value: config.KeyRef(pub)}})
}
