package yubikey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"

	"paepcke.de/pcscid/pcsc"
)

// Slot is the PIV key slot that holds the WireGuard key. The key-management
// slot is used so that a login certificate in the authentication slot stays untouched.
const Slot = 0x9d

// ErrNoCard means no YubiKey could be opened.
var ErrNoCard = errors.New("no YubiKey found")

// CardInfo names one YubiKey that is present.
type CardInfo struct {
	// Reader is the name of the smart card reader the card sits in.
	Reader string
	// PublicKey is the key of the slot. It is zero while the slot holds no key.
	PublicKey [32]byte
}

// defaultManagementKey is the factory value every YubiKey ships with.
var defaultManagementKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)

var aidPIV = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}

// transmitter sends one APDU and returns the raw response, status words included.
// A *pcsc.Card and the test double both satisfy it.
type transmitter interface {
	Transmit(apdu []byte, maxResp int) ([]byte, error)
}

// apduErr is a status word other than 9000.
type apduErr struct{ sw1, sw2 byte }

func (e *apduErr) Error() string {
	status := uint16(e.sw1)<<8 | uint16(e.sw2)
	msg := ""
	switch {
	case status == 0x6982:
		msg = ": security status not satisfied"
	case status == 0x6983:
		msg = ": authentication method blocked"
	case status == 0x6a82 || status == 0x6a88:
		msg = ": data object not found"
	case status&0xfff0 == 0x63c0:
		msg = fmt.Sprintf(": wrong PIN or management key, %d tries left", status&0xf)
	}
	return fmt.Sprintf("smart card error %04x%s", status, msg)
}

// send transmits one APDU and returns the body without the status words. A 61xx
// answer, meaning more bytes follow, is followed up with GET RESPONSE.
func send(tx transmitter, ins, p1, p2 byte, data []byte) ([]byte, error) {
	req := make([]byte, 5+len(data))
	req[1], req[2], req[3], req[4] = ins, p1, p2, byte(len(data))
	copy(req[5:], data)
	raw, err := tx.Transmit(req, 0)
	if err != nil {
		return nil, err
	}
	var body []byte
	for len(raw) >= 2 && raw[len(raw)-2] == 0x61 {
		body = append(body, raw[:len(raw)-2]...)
		le := raw[len(raw)-1]
		raw, err = tx.Transmit([]byte{0x00, 0xc0, 0x00, 0x00, le}, 0)
		if err != nil {
			return nil, err
		}
	}
	if len(raw) < 2 {
		return nil, errors.New("truncated card response")
	}
	if raw[len(raw)-2] != 0x90 || raw[len(raw)-1] != 0x00 {
		return nil, &apduErr{raw[len(raw)-2], raw[len(raw)-1]}
	}
	return append(body, raw[:len(raw)-2]...), nil
}

// Card is the WireGuard key on a real YubiKey, reached through the local
// pcscd daemon.
type Card struct {
	client *pcsc.Client
	card   transmitter
	unplug func() error
	pin    string
	policy byte // PIN policy of the slot, from its metadata
	pub    [32]byte
}

// Inventory lists every YubiKey that is present, in the order of its readers.
func Inventory() ([]CardInfo, error) {
	client, names, err := scan()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	var cards []CardInfo
	for _, name := range names {
		card, err := client.Connect(name, pcsc.ProtocolAny)
		if err != nil {
			continue
		}
		info := CardInfo{Reader: name}
		_, err = send(card, 0xa4, 0x04, 0x00, aidPIV)
		if err == nil {
			info.PublicKey, _, _ = slotPublicKey(card)
		}
		card.Disconnect(pcsc.LeaveCard)
		if err == nil {
			cards = append(cards, info)
		}
	}
	if len(cards) == 0 {
		return nil, ErrNoCard
	}
	return cards, nil
}

// Open connects to the YubiKey in the named reader, or in the first one that
// holds a YubiKey when the name is empty, and reads its key slot. An empty pin
// means no PIN.
func Open(pin, reader string) (*Card, error) {
	c, err := connect(pin, reader)
	if err != nil {
		return nil, err
	}
	c.pub, c.policy, err = slotPublicKey(c.card)
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// connect opens the PIV application of the YubiKey in the named reader, or of
// the first one it finds when the name is empty. The key slot is not read, so it
// also reaches a card whose slot is still empty.
func connect(pin, reader string) (*Card, error) {
	client, names, err := scan()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if reader != "" && name != reader {
			continue
		}
		card, err := client.Connect(name, pcsc.ProtocolAny)
		if err != nil {
			continue
		}
		if _, err := send(card, 0xa4, 0x04, 0x00, aidPIV); err != nil {
			card.Disconnect(pcsc.LeaveCard)
			continue
		}
		return &Card{client: client, card: card, pin: pin, unplug: func() error { return card.Disconnect(pcsc.LeaveCard) }}, nil
	}
	client.Close()
	return nil, ErrNoCard
}

// scan connects to the smart card daemon and lists the readers that hold a card.
func scan() (*pcsc.Client, []string, error) {
	client, err := pcsc.New("", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("connecting to the smart card daemon: %w", err)
	}
	states, err := client.States()
	if err != nil {
		client.Close()
		return nil, nil, fmt.Errorf("listing smart cards: %w", err)
	}
	var names []string
	for _, state := range states {
		if state.State&pcsc.ReaderPresent != 0 {
			names = append(names, state.Reader)
		}
	}
	return client, names, nil
}

// Close releases the card.
func (c *Card) Close() error {
	c.unplug()
	return c.client.Close()
}

// PublicKey implements Key.
func (c *Card) PublicKey() [32]byte { return c.pub }

// SharedSecret implements Key. It blocks until the user touches the card.
func (c *Card) SharedSecret(peer [32]byte) ([32]byte, error) {
	if err := c.verifyPIN(); err != nil {
		return [32]byte{}, err
	}
	data := append([]byte{0x7c, 0x25, 0x82, 0x00, 0x85, 0x20}, peer[:]...)
	resp, err := send(c.card, 0x87, 0xe1, Slot, data)
	if err != nil {
		return [32]byte{}, fmt.Errorf("YubiKey key exchange, touch the key: %w", err)
	}
	var outer, inner asn1.RawValue
	if _, err := asn1.Unmarshal(resp, &outer); err != nil || outer.Class != 1 || outer.Tag != 0x1c {
		return [32]byte{}, errors.New("unexpected key exchange response")
	}
	if _, err := asn1.Unmarshal(outer.Bytes, &inner); err != nil || inner.Class != 2 || inner.Tag != 2 || len(inner.Bytes) != 32 {
		return [32]byte{}, errors.New("unexpected key exchange response")
	}
	var out [32]byte
	copy(out[:], inner.Bytes)
	return out, nil
}

// verifyPIN presents the PIN when the slot's policy asks for it. A PIN sent
// to a slot that does not want one costs a retry, so the policy decides.
func (c *Card) verifyPIN() error {
	const once, always = 0x02, 0x03
	switch c.policy {
	case always:
		return verifyPIN(c.card, c.pin)
	case once:
		if _, err := send(c.card, 0x20, 0x00, 0x80, nil); err != nil {
			return verifyPIN(c.card, c.pin)
		}
	}
	return nil
}

func verifyPIN(tx transmitter, pin string) error {
	if len(pin) == 0 {
		return errors.New("PIN required but wasn't provided")
	}
	if len(pin) > 8 {
		return errors.New("PIN longer than 8 bytes")
	}
	data := bytes.Repeat([]byte{0xff}, 8)
	copy(data, pin)
	if _, err := send(tx, 0x20, 0x00, 0x80, data); err != nil {
		return fmt.Errorf("verify PIN: %w", err)
	}
	return nil
}

// Generate creates a new X25519 key on the card in the named reader and returns
// its public key. It overwrites whatever the slot held before. Every later use needs a touch.
func Generate(pin, reader string) ([32]byte, error) {
	yk, err := connect("", reader)
	if err != nil {
		return [32]byte{}, err
	}
	defer yk.Close()
	if err := authenticateManagement(yk.card, defaultManagementKey); err != nil {
		return [32]byte{}, fmt.Errorf("authenticating with the management key: %w", err)
	}
	pinPolicy := byte(0x01) // never
	if pin != "" {
		pinPolicy = 0x03 // always
	}
	data := []byte{0xac, 0x09, 0x80, 0x01, 0xe1, 0xaa, 0x01, pinPolicy, 0xab, 0x01, 0x02}
	if _, err := send(yk.card, 0x47, 0x00, Slot, data); err != nil {
		return [32]byte{}, fmt.Errorf("generating the key on the YubiKey: %w", err)
	}
	pub, _, err := slotPublicKey(yk.card)
	return pub, err
}

// slotPublicKey reads the slot's metadata: its PIN policy and public key.
func slotPublicKey(tx transmitter) (pub [32]byte, policy byte, err error) {
	meta, err := send(tx, 0xf7, 0x00, Slot, nil)
	if err != nil {
		return pub, 0, fmt.Errorf("reading slot 9d: %w", err)
	}
	var key []byte
	for len(meta) > 0 {
		var v asn1.RawValue
		if meta, err = asn1.Unmarshal(meta, &v); err != nil {
			return pub, 0, fmt.Errorf("reading slot 9d: %w", err)
		}
		switch {
		case v.Class != 0 || v.IsCompound:
		case v.Tag == 2 && len(v.Bytes) == 2:
			policy = v.Bytes[0]
		case v.Tag == 4:
			key = v.Bytes
		}
	}
	if len(key) != 34 || key[0] != 0x86 || key[1] != 32 {
		return pub, 0, errors.New("slot 9d holds no X25519 key, run enroll first")
	}
	public, err := ecdh.X25519().NewPublicKey(key[2:])
	if err != nil {
		return pub, 0, errors.New("slot 9d holds no X25519 key, run enroll first")
	}
	copy(pub[:], public.Bytes())
	return pub, policy, nil
}

// authenticateManagement performs the mutual challenge-response with the card
// management key (9b), as SP 800-73 Appendix A.2 defines it. YubiKeys from
// firmware 5.3 on say with the key's metadata whether it is AES or triple DES.
func authenticateManagement(tx transmitter, key []byte) error {
	meta, err := send(tx, 0xf7, 0x00, 0x9b, nil)
	if err != nil {
		return fmt.Errorf("determining the management key type: %w", err)
	}
	alg := byte(0x03) // triple DES
	if len(meta) > 2 {
		alg = meta[2]
	}
	challengeLength, keyLength := byte(8), 24
	switch alg {
	case 0x08:
		challengeLength, keyLength = 16, 16
	case 0x0a:
		challengeLength, keyLength = 16, 24
	case 0x0c:
		challengeLength, keyLength = 16, 32
	default:
		alg = 0x03
	}
	if len(key) != keyLength {
		return fmt.Errorf("management key length %d, expected %d", len(key), keyLength)
	}
	resp, err := send(tx, 0x87, alg, 0x9b, []byte{0x7c, 0x02, 0x80, 0x00})
	if err != nil {
		return fmt.Errorf("management key challenge: %w", err)
	}
	if len(resp) != 4+int(challengeLength) || !bytes.Equal(resp[:4], []byte{0x7c, challengeLength + 2, 0x80, challengeLength}) {
		return errors.New("invalid management key challenge")
	}
	var block cipher.Block
	if alg == 0x03 {
		block, err = des.NewTripleDESCipher(key)
	} else {
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return err
	}
	cardResponse := make([]byte, challengeLength)
	block.Decrypt(cardResponse, resp[4:4+int(challengeLength)])
	challenge := make([]byte, challengeLength)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return fmt.Errorf("reading random data: %w", err)
	}
	response := make([]byte, challengeLength)
	block.Encrypt(response, challenge)
	data := append([]byte{0x7c, (challengeLength + 2) * 2, 0x80, challengeLength}, cardResponse...)
	data = append(data, 0x81, challengeLength)
	data = append(data, challenge...)
	resp, err = send(tx, 0x87, alg, 0x9b, data)
	if err != nil {
		return fmt.Errorf("management key challenge response: %w", err)
	}
	if len(resp) != 4+int(challengeLength) || !bytes.Equal(resp[:4], []byte{0x7c, challengeLength + 2, 0x82, challengeLength}) {
		return errors.New("invalid management key challenge response")
	}
	if !bytes.Equal(resp[4:4+int(challengeLength)], response) {
		return errors.New("management key challenge failed")
	}
	return nil
}
