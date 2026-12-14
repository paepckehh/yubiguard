package yubikey

import (
	"bytes"
	"crypto/des"
	"errors"
	"slices"
	"testing"
)

// fakeCard answers each APDU with the first matching rule.
type fakeCard struct {
	rules []rule
	sent  [][]byte
}

type rule struct {
	apdu []byte                  // prefix of the request
	resp []byte                  // raw answer, status words included
	fn   func(req []byte) []byte // answers from the request when set
}

func (f *fakeCard) Transmit(apdu []byte, _ int) ([]byte, error) {
	f.sent = append(f.sent, slices.Clone(apdu))
	for _, r := range f.rules {
		if bytes.HasPrefix(apdu[1:], r.apdu) {
			if r.fn != nil {
				return r.fn(apdu), nil
			}
			return slices.Clone(r.resp), nil
		}
	}
	return []byte{0x6f, 0x00}, nil
}

var (
	cardPub = bytes.Repeat([]byte{0x11}, 32)
	shared  = bytes.Repeat([]byte{0x33}, 32)
)

// metadata answers the slot's metadata: X25519, the given PIN policy, the public key.
func metadata(policy byte) []byte {
	resp := []byte{0x01, 0x01, 0xe1, 0x02, 0x02, policy, 0x02, 0x04, 0x22, 0x86, 0x20}
	return append(append(resp, cardPub...), 0x90, 0x00)
}

func pubkeyBytes() []byte {
	peer := pubkey()
	return peer[:]
}

func pubkey() [32]byte {
	var out [32]byte
	copy(out[:], cardPub)
	return out
}

func count(f *fakeCard, ins byte) int {
	var n int
	for _, apdu := range f.sent {
		if len(apdu) > 1 && apdu[1] == ins {
			n++
		}
	}
	return n
}

func TestSendFollowsGetResponse(t *testing.T) {
	t.Parallel()
	f := &fakeCard{rules: []rule{
		{apdu: []byte{0xa4}, resp: []byte{0x01, 0x02, 0x61, 0x04}},
		{apdu: []byte{0xc0, 0x00, 0x00}, resp: []byte{0x03, 0x04, 0x05, 0x06, 0x90, 0x00}},
	}}
	got, err := send(f, 0xa4, 0x04, 0x00, nil)
	if err != nil || !bytes.Equal(got, []byte{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("send = %x, %v", got, err)
	}
}

func TestSendStatusError(t *testing.T) {
	t.Parallel()
	f := &fakeCard{rules: []rule{{apdu: []byte{0x87}, resp: []byte{0x69, 0x82}}}}
	_, err := send(f, 0x87, 0xe1, Slot, nil)
	var e *apduErr
	if !errors.As(err, &e) || e.sw1 != 0x69 || e.sw2 != 0x82 {
		t.Fatalf("err = %v", err)
	}
	if got := err.Error(); got != "smart card error 6982: security status not satisfied" {
		t.Errorf("message = %q", got)
	}
}

// A PIN sent to a slot that does not want one costs a retry, so only a slot
// with the "always" policy sees a VERIFY.
func TestSharedSecret(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		policy byte
		pin    string
		want   int
		wantOK bool
	}{
		{"never", 0x01, "123456", 0, true},
		{"always", 0x03, "123456", 1, true},
		{"always without pin", 0x03, "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := append([]byte{0x7c, 0x22, 0x82, 0x20}, shared...)
			f := &fakeCard{rules: []rule{
				{apdu: []byte{0x20, 0x00, 0x80, 0x08}, resp: []byte{0x90, 0x00}},
				{apdu: []byte{0x87}, resp: append(resp, 0x90, 0x00)},
			}}
			c := &Card{card: f, pin: tc.pin, policy: tc.policy}
			got, err := c.SharedSecret(pubkey())
			if tc.wantOK != (err == nil) {
				t.Fatalf("err = %v", err)
			}
			if !tc.wantOK {
				return
			}
			if !bytes.Equal(got[:], shared) {
				t.Errorf("shared secret = %x", got)
			}
			if n := count(f, 0x20); n != tc.want {
				t.Errorf("VERIFY APDUs = %d, want %d", n, tc.want)
			}
			want := append([]byte{0x00, 0x87, 0xe1, Slot, 0x26, 0x7c, 0x25, 0x82, 0x00, 0x85, 0x20}, pubkeyBytes()...)
			if last := f.sent[len(f.sent)-1]; !bytes.Equal(last, want) {
				t.Errorf("key exchange APDU = %x", last)
			}
		})
	}
}

func TestSlotPublicKey(t *testing.T) {
	t.Parallel()
	for _, policy := range []byte{0x01, 0x03} {
		f := &fakeCard{rules: []rule{{apdu: []byte{0xf7}, resp: metadata(policy)}}}
		pub, got, err := slotPublicKey(f)
		if err != nil || pub != pubkey() || got != policy {
			t.Errorf("policy %x: pub = %x, policy = %x, err = %v", policy, pub, got, err)
		}
	}
}

func TestSlotPublicKeyMissingKey(t *testing.T) {
	t.Parallel()
	f := &fakeCard{rules: []rule{{apdu: []byte{0xf7}, resp: []byte{0x01, 0x01, 0xe1, 0x90, 0x00}}}}
	if _, _, err := slotPublicKey(f); err == nil {
		t.Error("expected an error for a slot without a key")
	}
}

// The fake card answers the management key challenge the way a card does: its
// witness is a block encrypted under the management key, and it expects the
// client's challenge back encrypted the same way.
func TestAuthenticateManagement(t *testing.T) {
	t.Parallel()
	block, err := des.NewTripleDESCipher(defaultManagementKey)
	if err != nil {
		t.Fatal(err)
	}
	witness := bytes.Repeat([]byte{0x5a}, 8)
	encrypted := make([]byte, 8)
	block.Encrypt(encrypted, witness)
	first := append([]byte{0x7c, 0x0a, 0x80, 0x08}, encrypted...)
	f := &fakeCard{rules: []rule{
		{apdu: []byte{0xf7}, resp: []byte{0x01, 0x01, 0x03, 0x90, 0x00}},
		{apdu: []byte{0x87, 0x03, 0x9b, 0x04, 0x7c, 0x02}, resp: append(first, 0x90, 0x00)},
		{apdu: []byte{0x87, 0x03, 0x9b}, fn: func(req []byte) []byte {
			answer := make([]byte, 8)
			block.Encrypt(answer, req[19:27])
			return append(append([]byte{0x7c, 0x0a, 0x82, 0x08}, answer...), 0x90, 0x00)
		}},
	}}
	if err := authenticateManagement(f, defaultManagementKey); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticateManagementRejectsShortResponse(t *testing.T) {
	t.Parallel()
	f := &fakeCard{rules: []rule{
		{apdu: []byte{0xf7}, resp: []byte{0x01, 0x01, 0x03, 0x90, 0x00}},
		{apdu: []byte{0x87}, resp: []byte{0x90, 0x00}},
	}}
	if err := authenticateManagement(f, defaultManagementKey); err == nil {
		t.Error("expected an error for an empty challenge")
	}
}

func TestPINProtectedSlotNeedsPIN(t *testing.T) {
	t.Parallel()
	f := &fakeCard{rules: []rule{{apdu: []byte{0x87}, resp: []byte{0x90, 0x00}}}}
	c := &Card{card: f, pin: "", policy: 0x03}
	if _, err := c.SharedSecret([32]byte{}); err == nil {
		t.Error("expected an error without a PIN")
	}
}
