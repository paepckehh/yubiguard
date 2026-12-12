package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"golang.zx2c4.com/wireguard/device"

	"paepcke.de/yubiguard-go/internal/config"
	"paepcke.de/yubiguard-go/internal/store"
	"paepcke.de/yubiguard-go/internal/tunnel"
	"paepcke.de/yubiguard-go/internal/version"
	"paepcke.de/yubiguard-go/internal/yubikey"
)

// start brings the tunnel up and waits until the program is interrupted.
func start(args []string) error {
	f, err := parse("run", args)
	if err != nil {
		return err
	}
	fmt.Println("yubiguard-go", version.Version)
	cfg, err := config.Parse(f.config)
	if err != nil {
		return err
	}
	card, err := yubikey.Open("")
	if err != nil {
		return err
	}
	defer card.Close()
	if card.PublicKey() != cfg.CardPublicKey {
		return errors.New("the YubiKey holds a different key than the config names, run enroll on this card or use the right config")
	}
	fmt.Println("Touch the YubiKey now: one touch unlocks the key for this session, no later handshake needs a touch")
	session, seeds, err := yubikey.Unlock(card)
	if err != nil {
		return err
	}
	defer session.Close()
	if !session.Pinned() {
		fmt.Fprintln(os.Stderr, "warning: this system does not keep the session key in RAM, a swap file could write it to disk")
	}
	if needsStore(cfg) {
		secrets, err := store.Open(config.StoreFile(f.config), cfg.CardPublicKey, seeds)
		if err != nil {
			return err
		}
		for i := range cfg.Peers {
			if cfg.Peers[i].SealedPSK {
				name := base64.StdEncoding.EncodeToString(cfg.Peers[i].PublicKey[:])
				cfg.Peers[i].PresharedKey = device.NoisePresharedKey(secrets[name])
			}
		}
	}
	tun, err := tunnel.New(cfg, session, f.verbose)
	if err != nil {
		return err
	}
	defer tun.Close()
	if err := tun.Up(); err != nil {
		return err
	}
	fmt.Println("tunnel is up, the YubiKey is not needed until the next start, Ctrl-C stops it")

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	return nil
}

// needsStore reports whether any peer has a sealed preshared key.
func needsStore(cfg *config.Config) bool {
	for _, peer := range cfg.Peers {
		if peer.SealedPSK {
			return true
		}
	}
	return false
}
