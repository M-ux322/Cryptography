package algorithms

import (
	"bytes"
	"testing"
)

func TestMAGENTATransforms(t *testing.T) {
	var seen [256]bool
	for _, b := range magentaTable {
		if seen[b] {
			t.Fatalf("f повторяет %d", b)
		}
		seen[b] = true
	}
	if magentaTable[0] != 1 || magentaTable[255] != 0 || magentaTable[161] != 161 {
		t.Fatal("значения f из разделов 2 и 4.1")
	}
	if a, b := magentaPE(38, 141); a != 236 || b != 236 {
		t.Fatalf("PE(38,141) = (%d,%d)", a, b)
	}
	var input [16]byte
	for i := range input {
		input[i] = 102
	}
	if got := magentaE(input); !bytes.Equal(got, make([]byte, 8)) {
		t.Fatalf("E(102,...,102) = %X", got)
	}
	for i := range input {
		input[i] = byte(i)
	}
	output := magentaT(input)
	var reversed [16]byte
	for i := range reversed {
		reversed[i] = input[15-i]
	}
	check := magentaT(reversed)
	for i := range check {
		if check[i] != output[15-i] {
			t.Fatal("нарушена симметрия T")
		}
	}
}

func TestMAGENTA(t *testing.T) {
	key := fromHex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	plain := key[:16]
	orders := [][]int{{0, 0, 1, 1, 0, 0}, {0, 1, 2, 2, 1, 0}, {0, 1, 2, 3, 3, 2, 1, 0}}
	for i, n := range []int{16, 24, 32} {
		m, err := NewMAGENTA(key[:n])
		if err != nil {
			t.Fatal(err)
		}
		for j, k := range orders[i] {
			if !bytes.Equal(m.feistel.roundKeys[j], key[8*k:8*(k+1)]) {
				t.Fatalf("ключ %d бит, раунд %d", n*8, j+1)
			}
		}
		cipher := m.Encrypt(plain)
		if bytes.Equal(cipher, plain) || !bytes.Equal(m.Decrypt(cipher), plain) || !bytes.Equal(m.Encrypt(plain), cipher) {
			t.Fatalf("ключ %d бит", n*8)
		}
	}
}
