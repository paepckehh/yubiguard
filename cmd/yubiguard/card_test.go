package main

import (
	"strings"
	"testing"

	"paepcke.de/yubiguard/internal/yubikey"
)

var present = []yubikey.CardInfo{{Reader: "reader A"}, {Reader: "reader B", PublicKey: [32]byte{7}}, {Reader: "reader C"}}

// With several YubiKeys present, the one the config names is taken without a
// question, whichever position it is in.
func TestPickCardTakesTheKeyTheConfigNames(t *testing.T) {
	t.Parallel()
	card, err := pickCard(present, [32]byte{7}, strings.NewReader(""))
	if err != nil || card.Reader != "reader B" {
		t.Fatalf("card = %+v, err = %v", card, err)
	}
	if _, err := pickCard(present, [32]byte{9}, strings.NewReader("1\n")); err == nil {
		t.Error("a card was taken although none holds the key the config names")
	}
}

func TestPickCardAsksTheUser(t *testing.T) {
	t.Parallel()
	card, err := pickCard(present, [32]byte{}, strings.NewReader("3\n"))
	if err != nil || card.Reader != "reader C" {
		t.Fatalf("card = %+v, err = %v", card, err)
	}
	for _, answer := range []string{"0\n", "4\n", "abc\n", ""} {
		if _, err := pickCard(present, [32]byte{}, strings.NewReader(answer)); err == nil {
			t.Errorf("answer %q was accepted", answer)
		}
	}
}
