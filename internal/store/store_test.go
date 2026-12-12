package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testSeeds(t *testing.T) Seeds {
	t.Helper()
	seeds, err := DeriveSeeds([32]byte{7, 7, 7})
	if err != nil {
		t.Fatal(err)
	}
	return seeds
}

func sealedStore(t *testing.T, secrets map[string][32]byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg0.conf.secrets")
	card := [32]byte{1, 2, 3}
	if err := Seal(path, card, secrets, testSeeds(t)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSealOpenRoundTrip(t *testing.T) {
	t.Parallel()
	secrets := map[string][32]byte{"peer-a": {9, 9}, "peer-b": {4, 4, 4}}
	data := sealedStore(t, secrets)
	got, err := open(data, [32]byte{1, 2, 3}, testSeeds(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range secrets {
		if got[name] != want {
			t.Errorf("secret %q differs", name)
		}
	}
	if len(got) != len(secrets) {
		t.Errorf("got %d secrets, want %d", len(got), len(secrets))
	}
}

func TestOpenRejectsBadStores(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func([]byte) []byte
		card   [32]byte
		want   error
	}{
		{"too short", func(d []byte) []byte { return d[:40] }, [32]byte{1, 2, 3}, ErrBadFormat},
		{"other card", func(d []byte) []byte { return d }, [32]byte{9, 9, 9}, ErrWrongCard},
		{"flip one byte of the record", func(d []byte) []byte { d[200] ^= 1; return d }, [32]byte{1, 2, 3}, ErrTampered},
		{"flip one byte of the signature", func(d []byte) []byte { d[len(d)-1] ^= 1; return d }, [32]byte{1, 2, 3}, ErrTampered},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.mutate(sealedStore(t, nil))
			_, err := open(data, tc.card, testSeeds(t))
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOpenRejectsWrongSigningSeed(t *testing.T) {
	t.Parallel()
	data := sealedStore(t, nil)
	other, err := DeriveSeeds([32]byte{8, 8, 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(data, [32]byte{1, 2, 3}, other); !errors.Is(err, ErrTampered) {
		t.Errorf("err = %v, want ErrTampered", err)
	}
}
