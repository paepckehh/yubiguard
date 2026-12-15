// Package config reads and rewrites WireGuard client configuration files.
//
// A yubiguard config is an ordinary wg.conf. Only two values differ from a stock
// file: the interface PrivateKey is a visible reference to the key on the
// YubiKey, and a peer preshared key may be a marker pointing into the sealed store.
package config

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"paepcke.de/yubiguard/third_party/wireguard/device"
)

// KeyRefPrefix starts every interface private key that lives on a YubiKey. The
// base64 encoded card public key follows it.
const KeyRefPrefix = "YUBIGUARD-ON-YUBIKEY-PIV-X25519:"

// SealedPSK marks a peer preshared key that lives in the sealed store.
const SealedPSK = "YUBIGUARD-SEALED-MLKEM768"

// DefaultMTU is the wg-quick default.
const DefaultMTU = 1420

var (
	// ErrNoKeyRef means the interface PrivateKey is not a yubiguard reference.
	ErrNoKeyRef = errors.New("interface PrivateKey is not a yubiguard key reference")
	// ErrBadKeyRef means the reference does not carry a valid 32-byte public key.
	ErrBadKeyRef = errors.New("interface PrivateKey reference has a malformed public key")
	// ErrSealedPSK means a peer has the sealed marker but no opened preshared key.
	ErrSealedPSK = errors.New("peer preshared key is sealed and has not been opened")
)

// StoreFile returns the sealed store that belongs to a config file.
func StoreFile(configPath string) string { return configPath + ".secrets" }

// KeyRef builds the PrivateKey reference for a card public key.
func KeyRef(pub [32]byte) string {
	return KeyRefPrefix + base64.StdEncoding.EncodeToString(pub[:])
}

// Entry is one key/value line of a config file, kept in file order. A section
// header is an entry with an empty Key.
type Entry struct {
	Section string
	Key     string
	Value   string
	// Line is the 1-based number of the line in the file.
	Line int
}

// Peer is one [Peer] section.
type Peer struct {
	PublicKey  device.NoisePublicKey
	AllowedIPs string
	Endpoint   string
	// SealedPSK is true when the preshared key comes from the sealed store.
	SealedPSK bool
	// PlainPSK is set when the config holds the preshared key in plaintext. It
	// is the value that enroll moves into the sealed store.
	PlainPSK device.NoisePresharedKey
	// PresharedKey is set by the caller once the store is opened.
	PresharedKey device.NoisePresharedKey
}

// Config is a parsed wg.conf file.
type Config struct {
	// Path is the file the config was read from.
	Path string
	// Entries lists every key/value line in file order.
	Entries []Entry
	// CardPublicKey is the public key named by the PrivateKey reference.
	CardPublicKey [32]byte
	// Address, DNS and MTU are the [Interface] values.
	Address []string
	DNS     []string
	MTU     int
	// Peers lists the [Peer] sections in file order.
	Peers []Peer
}

// Parse reads a wg.conf file. An error names the offending line.
func Parse(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(path, string(data), true)
}

// ParseForEnroll reads a config whose PrivateKey may still be any value, because
// enroll replaces it with the card reference. A card reference that is present
// must be well formed.
func ParseForEnroll(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(path, string(data), false)
}

func parse(path, data string, needKeyRef bool) (*Config, error) {
	cfg := &Config{Path: path, MTU: DefaultMTU}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section, _ = strings.CutPrefix(line, "[")
			section, _ = strings.CutSuffix(section, "]")
			section = strings.TrimSpace(section)
			cfg.Entries = append(cfg.Entries, Entry{Section: section, Line: lineNo})
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			return nil, fmt.Errorf("%s:%d: missing '='", path, lineNo)
		}
		cfg.Entries = append(cfg.Entries, Entry{
			Section: section,
			Key:     strings.TrimSpace(key),
			Value:   strings.TrimSpace(value),
			Line:    lineNo,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.build(); err != nil && (needKeyRef || !errors.Is(err, ErrNoKeyRef)) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// build derives the typed fields from the entries.
func (cfg *Config) build() error {
	var peer *Peer
	var keyErr error
	for _, e := range cfg.Entries {
		switch {
		case e.Key == "":
			peer = nil
		case e.Section == "Interface" && e.Key == "PrivateKey":
			if err := cfg.setCardKey(e.Value); err != nil {
				keyErr = fmt.Errorf("line %d: %w", e.Line, err)
			}
		case e.Section == "Interface" && e.Key == "Address":
			cfg.Address = append(cfg.Address, e.Value)
		case e.Section == "Interface" && e.Key == "DNS":
			cfg.DNS = append(cfg.DNS, e.Value)
		case e.Section == "Interface" && e.Key == "MTU":
			mtu, err := strconv.Atoi(e.Value)
			if err != nil || mtu < 576 || mtu > 65535 {
				return fmt.Errorf("line %d: invalid MTU %q", e.Line, e.Value)
			}
			cfg.MTU = mtu
		case e.Section == "Peer" && e.Key == "PublicKey":
			// A PresharedKey may come before the PublicKey of its peer, so the peer
			// may exist already, without a key.
			if peer == nil || peer.PublicKey != ([32]byte{}) {
				cfg.Peers = append(cfg.Peers, Peer{})
				peer = &cfg.Peers[len(cfg.Peers)-1]
			}
			if err := decodeKey((*[32]byte)(&peer.PublicKey), e.Value); err != nil {
				return fmt.Errorf("line %d: %w", e.Line, err)
			}
		case e.Section != "Peer" || peer == nil && e.Key != "PresharedKey":
			continue
		case e.Key == "PresharedKey":
			// A PresharedKey may come before the PublicKey of its peer, so the peer
			// is created early and the PublicKey fills it in.
			if peer == nil {
				cfg.Peers = append(cfg.Peers, Peer{})
				peer = &cfg.Peers[len(cfg.Peers)-1]
			}
			if e.Value == SealedPSK {
				peer.SealedPSK = true
			} else if err := decodeKey((*[32]byte)(&peer.PlainPSK), e.Value); err != nil {
				return fmt.Errorf("line %d: %w", e.Line, err)
			}
		case e.Key == "AllowedIPs":
			peer.AllowedIPs = strings.Join(append(strings.Split(peer.AllowedIPs, ","), e.Value), ",")
		case e.Key == "Endpoint":
			peer.Endpoint = e.Value
		}
	}
	if len(cfg.Peers) == 0 {
		return errors.New("no [Peer] section")
	}
	return keyErr
}

func (cfg *Config) setCardKey(value string) error {
	if !strings.HasPrefix(value, KeyRefPrefix) {
		return ErrNoKeyRef
	}
	if err := decodeKey(&cfg.CardPublicKey, strings.TrimPrefix(value, KeyRefPrefix)); err != nil {
		return ErrBadKeyRef
	}
	return nil
}

func decodeKey(dst *[32]byte, value string) error {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != len(dst) {
		return errors.New("not a 32-byte base64 key")
	}
	copy(dst[:], raw)
	return nil
}

// Change replaces the value of the entry on the given line during a rewrite.
type Change struct {
	Line  int
	Value string
}

// Rewrite writes the config back, changing only the values of the listed lines.
// Every other byte of the file stays where it is.
func Rewrite(cfg *Config, changes []Change) error {
	data, err := os.ReadFile(cfg.Path)
	if err != nil {
		return err
	}
	replaced := make(map[int]string, len(changes))
	for _, c := range changes {
		replaced[c.Line] = c.Value
	}
	var out strings.Builder
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := sc.Text()
		if value, ok := replaced[lineNo]; ok {
			i := strings.Index(line, "=")
			out.WriteString(line[:i+1] + " " + value + "\n")
			continue
		}
		out.WriteString(line + "\n")
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return writeFile(cfg.Path, []byte(out.String()))
}

// Find returns the entries with the given section and key.
func (cfg *Config) Find(section, key string) []Entry {
	var found []Entry
	for _, e := range cfg.Entries {
		if e.Section == section && e.Key == key {
			found = append(found, e)
		}
	}
	return found
}

// PlainPSKs lists the entries that hold a plaintext preshared key.
func (cfg *Config) PlainPSKs() []Entry {
	var plain []Entry
	for _, e := range cfg.Find("Peer", "PresharedKey") {
		if e.Value != SealedPSK {
			plain = append(plain, e)
		}
	}
	return plain
}

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
