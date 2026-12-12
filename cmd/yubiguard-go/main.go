// Command yubiguard-go is a WireGuard client whose private key lives on a YubiKey.
//
//	enroll   generate the key on the YubiKey and prepare the config file
//	run      bring the tunnel up
//	version  print the version
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

	"paepcke.de/yubiguard-go/internal/store"
	"paepcke.de/yubiguard-go/internal/version"
	"paepcke.de/yubiguard-go/internal/yubikey"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "yubiguard-go:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	var err error
	switch args[0] {
	case "enroll":
		err = enroll(args[1:])
	case "seal":
		err = seal(args[1:])
	case "run":
		err = start(args[1:])
	case "version":
		fmt.Println("yubiguard-go", version.Version)
	case "-h", "--help", "help":
		err = usage()
	default:
		err = fmt.Errorf("unknown command %q\n\n%w", args[0], usage())
	}
	return err
}

func usage() error {
	_, err := fmt.Fprintln(os.Stderr, strings.TrimLeft(`
Usage:
  yubiguard-go enroll -config wg0.conf [-force] [-pin]
  yubiguard-go seal   -config wg0.conf   move preshared keys into the sealed store
  yubiguard-go run    -config wg0.conf [-verbose]
  yubiguard-go version

enroll generates the WireGuard key on the YubiKey (touch the key) and replaces
the private key line of the config with a reference to the key on the card.
It prints the public key that must be added as a peer on the server.
`, "\n"))
	return err
}

// flags holds the shared command-line flags of both commands.
type flags struct {
	config  string
	force   bool
	withPIN bool
	verbose bool
}

// parse reads the flags of one command. A missing config file name is an error.
func parse(name string, args []string) (flags, error) {
	var f flags
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&f.config, "config", "", "WireGuard config file")
	if name == "enroll" {
		fs.BoolVar(&f.force, "force", false, "overwrite a key that already exists on the YubiKey")
		fs.BoolVar(&f.withPIN, "pin", false, "protect the key with a PIN in addition to the touch")
	}
	if name == "run" {
		fs.BoolVar(&f.verbose, "verbose", false, "log WireGuard handshake activity")
	}
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	if f.config == "" {
		return f, errors.New("the -config flag is required")
	}
	return f, nil
}

// promptPIN reads a PIN from the terminal without echoing it. An empty answer
// means that no PIN is used.
func promptPIN() (string, error) {
	fmt.Fprint(os.Stderr, "YubiKey PIN: ")
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("reading the PIN: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// promptPINTwice reads a PIN twice and checks that both answers match.
func promptPINTwice() (string, error) {
	fmt.Fprintln(os.Stderr, "Set a PIN for the key on the YubiKey. Leave it empty for no PIN.")
	first, err := promptPIN()
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", nil
	}
	fmt.Fprint(os.Stderr, "Repeat the PIN: ")
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("reading the PIN: %w", err)
	}
	if second := strings.TrimSpace(string(raw)); second != first {
		return "", errors.New("the two PINs do not match")
	}
	return first, nil
}

// openStore opens the sealed store. It needs one card key exchange, so the
// user has to touch the key.
func openStore(key yubikey.Key, cardKey [32]byte, path string) (map[string][32]byte, error) {
	seeds, err := yubikey.StoreSeeds(key)
	if err != nil {
		return nil, fmt.Errorf("opening the sealed store: %w", err)
	}
	return store.Open(path, cardKey, seeds)
}
