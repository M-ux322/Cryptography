package algorithms

import "fmt"

type MAGENTA struct {
	feistel *Feistel
}

type magentaKeyExpander struct{}
type magentaRound struct{}

var magentaTable = func() [256]byte {
	const modulus = 0x165
	var table [256]byte
	value := byte(1)
	for i := 0; i < 255; i++ {
		table[i] = value
		value = multiplyRaw(value, 2, modulus&0xFF)
	}
	return table
}()

func NewMAGENTA(key []byte) (*MAGENTA, error) {
	if !validKeySize(len(key)) {
		return nil, fmt.Errorf("ключ MAGENTA должен содержать 16, 24 или 32 байта")
	}
	m := &MAGENTA{}
	m.SetKey(key)
	return m, nil
}

func (m *MAGENTA) BlockSize() int { return BlockSize }

func (m *MAGENTA) SetKey(key []byte) {
	if !validKeySize(len(key)) {
		panic("неверная длина ключа MAGENTA")
	}
	m.feistel = NewFeistel(magentaKeyExpander{}, magentaRound{})
	m.feistel.SetKey(key)
}

func (magentaKeyExpander) Expand(key []byte) [][]byte {
	var order []int
	switch len(key) {
	case 16:
		order = []int{0, 0, 1, 1, 0, 0}
	case 24:
		order = []int{0, 1, 2, 2, 1, 0}
	case 32:
		order = []int{0, 1, 2, 3, 3, 2, 1, 0}
	}
	key = append([]byte(nil), key...)
	keys := make([][]byte, len(order))
	for i, k := range order {
		keys[i] = key[8*k : 8*(k+1)]
	}
	return keys
}

func magentaA(x, y byte) byte { return magentaTable[x^magentaTable[y]] }

func magentaPE(x, y byte) (byte, byte) {
	return magentaA(x, y), magentaA(y, x)
}

func magentaPi(input [16]byte) [16]byte {
	var out [16]byte
	for i := 0; i < 8; i++ {
		out[2*i], out[2*i+1] = magentaPE(input[i], input[i+8])
	}
	return out
}

func magentaT(input [16]byte) [16]byte {
	for i := 0; i < 4; i++ {
		input = magentaPi(input)
	}
	return input
}

func magentaC(input [16]byte, iterations int) [16]byte {
	state := magentaT(input)
	for round := 1; round < iterations; round++ {
		next := input
		for i := 0; i < 8; i++ {
			next[i] ^= state[2*i]
			next[i+8] ^= state[2*i+1]
		}
		state = magentaT(next)
	}
	return state
}

func magentaE(input [16]byte) []byte {
	state := magentaC(input, 3)
	var result [8]byte
	for i := range result {
		result[i] = state[2*i]
	}
	return result[:]
}

func (magentaRound) Apply(block, key []byte) []byte {
	var input [16]byte
	copy(input[:8], block)
	copy(input[8:], key)
	return magentaE(input)
}

func (m *MAGENTA) Encrypt(block []byte) []byte {
	if len(block) != BlockSize {
		return nil
	}
	return m.feistel.Encrypt(block)
}

func magentaV(block []byte) []byte {
	result := make([]byte, BlockSize)
	copy(result, block[8:])
	copy(result[8:], block[:8])
	return result
}

func (m *MAGENTA) Decrypt(block []byte) []byte {
	if len(block) != BlockSize {
		return nil
	}
	return magentaV(m.Encrypt(magentaV(block)))
}

var _ Cipher = (*MAGENTA)(nil)
