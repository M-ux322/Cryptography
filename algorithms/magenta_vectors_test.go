package algorithms

import (
	"bytes"
	"testing"
)

func TestMAGENTAKnownAnswers(t *testing.T) {
	values := []struct {
		key, block, want string
	}{
		{"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0", "000102030405060708090a0b0c0d0e0f", "0909105491f0ef3d363eae828a504e2b"},
		{"800000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "588ebee01ddf366998f50d3ff58beaec"},
		{"8000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "9a199e39c2df1f1c17cea243f8e5147e"},
	}
	for _, v := range values {
		key, block, want := fromHex(v.key), fromHex(v.block), fromHex(v.want)
		m, err := NewMAGENTA(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Encrypt(block); !bytes.Equal(got, want) {
			t.Fatalf("%d бит: %X, ожидалось %X", len(key)*8, got, want)
		}
		if got := m.Decrypt(want); !bytes.Equal(got, block) {
			t.Fatalf("%d бит: %X, ожидалось %X", len(key)*8, got, block)
		}
	}
}
