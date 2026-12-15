package main

import (
	"encoding/base64"
	"fmt"
	"io"

	"paepcke.de/yubiguard/internal/yubikey"
)

// chooseCard decides which YubiKey a command uses. With several YubiKeys present
// it lists them all and takes the one whose key the config names, or asks the
// user when the config names none of them.
func chooseCard(want [32]byte, in io.Reader) (yubikey.CardInfo, error) {
	cards, err := yubikey.Inventory()
	if err != nil {
		return yubikey.CardInfo{}, err
	}
	if len(cards) == 1 {
		return cards[0], nil
	}
	return pickCard(cards, want, in)
}

// pickCard lists the cards and takes the one whose key the config names, or asks
// the user when the config names none of them.
func pickCard(cards []yubikey.CardInfo, want [32]byte, in io.Reader) (yubikey.CardInfo, error) {
	fmt.Println("YubiKeys found:")
	for i, card := range cards {
		fmt.Printf("  %d. %s, key %s\n", i+1, card.Reader, base64.StdEncoding.EncodeToString(card.PublicKey[:]))
	}
	if want != ([32]byte{}) {
		for i, card := range cards {
			if card.PublicKey == want {
				fmt.Printf("using YubiKey %d, the key the config names\n", i+1)
				return card, nil
			}
		}
		return yubikey.CardInfo{}, fmt.Errorf("none of the %d YubiKeys holds the key the config names, run enroll on one of them or use the right config", len(cards))
	}
	fmt.Print("Number of the YubiKey to use: ")
	var answer int
	if _, err := fmt.Fscanln(in, &answer); err != nil || answer < 1 || answer > len(cards) {
		return yubikey.CardInfo{}, fmt.Errorf("choose a YubiKey between 1 and %d", len(cards))
	}
	return cards[answer-1], nil
}
