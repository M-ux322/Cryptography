package algorithms

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
)

const BlockSize = 16
const lokiDelta uint64 = 0x9E3779B97F4A7C15

var lokiS1 = lokiSBox(13, 0x2911)
var lokiS2 = lokiSBox(11, 0xAA7)
var lokiP = lokiPermutation()

type LOKI97 struct {
	roundKeys [48]uint64
}

func validKeySize(n int) bool {
	return n == 16 || n == 24 || n == 32
}

func NewLOKI97(key []byte) (*LOKI97, error) {
	if !validKeySize(len(key)) {
		return nil, fmt.Errorf("ключ LOKI97 должен содержать 16, 24 или 32 байта")
	}
	c := &LOKI97{}
	c.SetKey(key)
	return c, nil
}

func (c *LOKI97) BlockSize() int { return BlockSize }

func lokiSBox(n int, modulus int64) []byte {
	table := make([]byte, 1<<n)
	p := big.NewInt(modulus)
	for i := range table {
		x := big.NewInt(int64(i ^ (len(table) - 1)))
		cube := polyMultiply(polyMultiply(x, x), x)
		_, remainder := polyDivMod(cube, p)
		table[i] = byte(remainder.Uint64())
	}
	return table
}

func lokiPermutation() [8][256]uint64 {
	var table [8][256]uint64
	var positions [64]int
	for i := range positions {
		output := (7-i%8)*8 + i/8
		positions[63-output] = i
	}
	for i := range table {
		for j := range table[i] {
			var input [8]byte
			input[i] = byte(j)
			table[i][j] = binary.BigEndian.Uint64(permuteBits(input[:], positions[:], true, 0))
		}
	}
	return table
}

func lokiKP(a, b uint64) uint64 {
	swap := ((a >> 32) ^ a) & uint64(uint32(b))
	return a ^ swap ^ (swap << 32)
}

func lokiF(a, b uint64) uint64 {
	a = lokiKP(a, b)
	var p uint64
	for i := 0; i < 8; i++ {
		expanded := bits.RotateLeft64(a, -8*i)
		var s byte
		switch i {
		case 0, 2, 5, 7:
			s = lokiS1[expanded&0x1FFF]
		default:
			s = lokiS2[expanded&0x7FF]
		}
		p |= lokiP[7-i][s]
	}

	keyBits := b >> 32
	var result uint64
	for i := 0; i < 8; i++ {
		x := uint64(byte(p >> (8 * i)))
		var s byte
		switch i {
		case 0, 1, 4, 5:
			s = lokiS1[x|((keyBits&31)<<8)]
			keyBits >>= 5
		default:
			s = lokiS2[x|((keyBits&7)<<8)]
			keyBits >>= 3
		}
		result |= uint64(s) << (8 * i)
	}
	return result
}

func (c *LOKI97) SetKey(key []byte) {
	if !validKeySize(len(key)) {
		panic("неверная длина ключа LOKI97")
	}
	k4 := binary.BigEndian.Uint64(key)
	k3 := binary.BigEndian.Uint64(key[8:])
	var k1, k2 uint64
	switch len(key) {
	case 16:
		k2, k1 = lokiF(k3, k4), lokiF(k4, k3)
	case 24:
		k2, k1 = binary.BigEndian.Uint64(key[16:]), lokiF(k4, k3)
	case 32:
		k2, k1 = binary.BigEndian.Uint64(key[16:]), binary.BigEndian.Uint64(key[24:])
	}
	for i := range c.roundKeys {
		next := k4 ^ lokiF(k1+k3+uint64(i+1)*lokiDelta, k2)
		c.roundKeys[i] = next
		k4, k3, k2, k1 = k3, k2, k1, next
	}
}

func (c *LOKI97) Encrypt(block []byte) []byte {
	if len(block) != BlockSize {
		return nil
	}
	left, right := binary.BigEndian.Uint64(block), binary.BigEndian.Uint64(block[8:])
	for i := 0; i < len(c.roundKeys); i += 3 {
		mixed := right + c.roundKeys[i]
		left, right = mixed+c.roundKeys[i+2], left^lokiF(mixed, c.roundKeys[i+1])
	}
	result := make([]byte, BlockSize)
	binary.BigEndian.PutUint64(result, right)
	binary.BigEndian.PutUint64(result[8:], left)
	return result
}

func (c *LOKI97) Decrypt(block []byte) []byte {
	if len(block) != BlockSize {
		return nil
	}
	right, left := binary.BigEndian.Uint64(block), binary.BigEndian.Uint64(block[8:])
	for i := len(c.roundKeys) - 3; i >= 0; i -= 3 {
		mixed := left - c.roundKeys[i+2]
		left, right = right^lokiF(mixed, c.roundKeys[i+1]), mixed-c.roundKeys[i]
	}
	result := make([]byte, BlockSize)
	binary.BigEndian.PutUint64(result, left)
	binary.BigEndian.PutUint64(result[8:], right)
	return result
}

var _ Cipher = (*LOKI97)(nil)
