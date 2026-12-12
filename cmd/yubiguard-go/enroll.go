package main

import (
	"encoding/base64"
	"errors"
	"fmt"

	"paepcke.de/yubiguard-go/internal/config"
	"paepcke.de/yubiguard-go/internal/yubikey"
)

// enroll generates the WireGuard key on the YubiKey and rewrites the config so
// that it refers to the key on the card. It prints the public key that has to
// be added as a peer on the server.
func enroll(args []string) error {
	f, err := parse("enroll", args)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(f.config)
	if err != nil {
		return err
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
	pub, err := yubikey.Generate(pin)
	if err != nil {
		return err
	}
	fmt.Printf("PublicKey: %s\n", base64.StdEncoding.EncodeToString(pub[:]))

	line := 0
	for _, e := range cfg.Entries {
		if e.Section == "Interface" && e.Key == "PrivateKey" {
			line = e.Line
		}
	}
	return config.Rewrite(cfg, []config.Change{{Line: line, Value: config.KeyRef(pub)}})
}
