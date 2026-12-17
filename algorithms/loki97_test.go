package algorithms

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func fromHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestLOKI97(t *testing.T) {
	key := fromHex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	plain := key[:16]
	expected := fromHex("75080E359F10FE640144B35C57128DAD")
	for _, n := range []int{16, 24, 32} {
		c, err := NewLOKI97(key[:n])
		if err != nil {
			t.Fatal(err)
		}
		actual := c.Encrypt(plain)
		if n == 32 && (c.roundKeys[0] != 0xECB82110452BF90A || c.roundKeys[47] != 0xF9539B20F3944405 || !bytes.Equal(actual, expected)) {
			t.Fatalf("Appendix A: SK[0]=%X SK[47]=%X блок=%X", c.roundKeys[0], c.roundKeys[47], actual)
		}
		if !bytes.Equal(c.Decrypt(actual), plain) || !bytes.Equal(c.Encrypt(plain), actual) {
			t.Fatalf("ключ %d бит", n*8)
		}
	}
}
