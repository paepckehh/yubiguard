package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"paepcke.de/yubiguard/third_party/wireguard/device"

	"paepcke.de/yubiguard/internal/config"
	"paepcke.de/yubiguard/internal/store"
	"paepcke.de/yubiguard/internal/tunnel"
	"paepcke.de/yubiguard/internal/version"
	"paepcke.de/yubiguard/internal/yubikey"
)

// errPlainPSK stops a run whose config holds a plaintext preshared key. Only the
// sealed store hands a preshared key to the device.
var errPlainPSK = errors.New("the config holds a plaintext preshared key, run seal first")

// start brings the tunnel up and waits until the program is interrupted.
func start(args []string) error {
	f, err := parse("run", args)
	if err != nil {
		return err
	}
	fmt.Println("yubiguard", version.Version)
	cfg, err := config.Parse(f.config)
	if err != nil {
		return err
	}
	if len(cfg.PlainPSKs()) > 0 {
		return errPlainPSK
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
		if err := applySealed(cfg, secrets); err != nil {
			return err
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

// applySealed hands every peer marked sealed its preshared key from the store.
func applySealed(cfg *config.Config, secrets map[string][32]byte) error {
	for i := range cfg.Peers {
		if !cfg.Peers[i].SealedPSK {
			continue
		}
		name := base64.StdEncoding.EncodeToString(cfg.Peers[i].PublicKey[:])
		psk, ok := secrets[name]
		if !ok {
			return fmt.Errorf("the sealed store holds no preshared key for peer %s, run seal again", name)
		}
		cfg.Peers[i].PresharedKey = device.NoisePresharedKey(psk)
	}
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
