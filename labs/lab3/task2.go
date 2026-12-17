package main

import (
	"fmt"
	"math/bits"
	"sync"
)

var _ KeyExpander = (*Rijndael)(nil)
var _ RoundFunction = (*Rijndael)(nil)
var _ Cipher = (*Rijndael)(nil)

var rconTable11B = [...]byte{
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
	0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A, 0x2F,
	0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A, 0xD4,
	0xB3, 0x7D, 0xFA, 0xEF, 0xC5,
}

type Rijndael struct {
	gf                GFService
	modulus           byte
	nb                int
	mu                sync.RWMutex
	once              sync.Once
	sbox, inverseSbox [256]byte
	mul               [15][256]byte
	roundKeys         [][]byte
	initErr           error
}

func validSize(n int) bool { return n == 16 || n == 24 || n == 32 }

func NewRijndael(blockBits int, modulus byte) (*Rijndael, error) {
	if blockBits != 128 && blockBits != 192 && blockBits != 256 {
		return nil, fmt.Errorf("блок должен иметь длину 128, 192 или 256 бит")
	}
	gf := GFService{}
	if !gf.IsIrreducible(modulus) {
		return nil, fmt.Errorf("приводимый модуль 0x%03X", 0x100|uint16(modulus))
	}
	return &Rijndael{gf: gf, modulus: modulus, nb: blockBits / 32}, nil
}

func (r *Rijndael) BlockSize() int { return r.nb * 4 }

func (r *Rijndael) initTables() error {
	for i := 0; i < 256; i++ {
		x := byte(i)
		var inv byte
		var err error
		if x != 0 {
			inv, err = r.gf.Inverse(x, r.modulus)
			if err != nil {
				return err
			}
		}
		r.sbox[i] = inv ^ bits.RotateLeft8(inv, 1) ^ bits.RotateLeft8(inv, 2) ^ bits.RotateLeft8(inv, 3) ^ bits.RotateLeft8(inv, 4) ^ 0x63
		y := bits.RotateLeft8(x, 1) ^ bits.RotateLeft8(x, 3) ^ bits.RotateLeft8(x, 6) ^ 0x05
		if y != 0 {
			r.inverseSbox[i], err = r.gf.Inverse(y, r.modulus)
			if err != nil {
				return err
			}
		}
		for _, c := range []byte{2, 3, 9, 11, 13, 14} {
			r.mul[c][i], err = r.gf.Multiply(c, x, r.modulus)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Rijndael) ensureInitialized() error {
	r.once.Do(func() { r.initErr = r.initTables() })
	return r.initErr
}

func (r *Rijndael) Expand(key []byte) [][]byte {
	keys, err := r.ExpandKey(key)
	if err != nil {
		panic(err)
	}
	return keys
}
func (r *Rijndael) ExpandKey(key []byte) ([][]byte, error) {
	if !validSize(len(key)) {
		return nil, fmt.Errorf("ключ должен иметь длину 128, 192 или 256 бит")
	}
	if err := r.ensureInitialized(); err != nil {
		return nil, err
	}
	return r.expandKey(key)
}

func (r *Rijndael) SetKey(key []byte) {
	if err := r.SetKeyChecked(key); err != nil {
		panic(err)
	}
}
func (r *Rijndael) SetKeyChecked(key []byte) error {
	keys, err := r.ExpandKey(key)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roundKeys = keys
	return nil
}

func (r *Rijndael) expandKey(key []byte) ([][]byte, error) {
	nk := len(key) / 4
	nr := r.nb
	if nk > nr {
		nr = nk
	}
	nr += 6
	words := make([][4]byte, r.nb*(nr+1))
	for i := 0; i < nk; i++ {
		copy(words[i][:], key[4*i:4*i+4])
	}
	rcon := byte(1)
	rconIndex := 0
	for i := nk; i < len(words); i++ {
		t := words[i-1]
		if i%nk == 0 {
			t = [4]byte{r.sbox[t[1]], r.sbox[t[2]], r.sbox[t[3]], r.sbox[t[0]]}
			if r.modulus == 0x1B {
				if rconIndex >= len(rconTable11B) {
					return nil, fmt.Errorf("недостаточно раундовых констант")
				}
				t[0] = r.gf.Add(t[0], rconTable11B[rconIndex])
				rconIndex++
			} else {
				t[0] = r.gf.Add(t[0], rcon)
				var err error
				rcon, err = r.gf.Multiply(rcon, 2, r.modulus)
				if err != nil {
					return nil, err
				}
			}
		} else if nk > 6 && i%nk == 4 {
			for j := range t {
				t[j] = r.sbox[t[j]]
			}
		}
		for j := range t {
			words[i][j] = r.gf.Add(words[i-nk][j], t[j])
		}
	}
	keys := make([][]byte, nr+1)
	for round := range keys {
		keys[round] = make([]byte, r.BlockSize())
		for c := 0; c < r.nb; c++ {
			copy(keys[round][4*c:4*c+4], words[round*r.nb+c][:])
		}
	}
	return keys, nil
}

func (r *Rijndael) addRoundKey(state, roundKey []byte) {
	for i := range state {
		state[i] = r.gf.Add(state[i], roundKey[i])
	}
}
func (r *Rijndael) subBytes(state []byte, inverse bool) {
	table := &r.sbox
	if inverse {
		table = &r.inverseSbox
	}
	for i, b := range state {
		state[i] = table[b]
	}
}
func (r *Rijndael) shiftRows(state []byte, inverse bool) {
	shifts := [4]int{0, 1, 2, 3}
	if r.nb == 8 {
		shifts = [4]int{0, 1, 3, 4}
	}
	var old [32]byte
	copy(old[:], state)
	for row := 1; row < 4; row++ {
		shift := shifts[row]
		if inverse {
			shift = r.nb - shift
		}
		for c := 0; c < r.nb; c++ {
			state[4*c+row] = old[4*((c+shift)%r.nb)+row]
		}
	}
}
func (r *Rijndael) mixColumns(state []byte, inverse bool) {
	coeff := [4]byte{2, 3, 1, 1}
	if inverse {
		coeff = [4]byte{14, 11, 13, 9}
	}
	for c := 0; c < r.nb; c++ {
		i := 4 * c
		old := [4]byte{state[i], state[i+1], state[i+2], state[i+3]}
		for row := 0; row < 4; row++ {
			var value byte
			for k := 0; k < 4; k++ {
				factor := coeff[(k-row+4)%4]
				term := old[k]
				if factor != 1 {
					term = r.mul[factor][old[k]]
				}
				value = r.gf.Add(value, term)
			}
			state[i+row] = value
		}
	}
}

func (r *Rijndael) Apply(block, roundKey []byte) []byte {
	if len(block) != r.BlockSize() || len(roundKey) != r.BlockSize() {
		panic("неверная длина блока или раундового ключа")
	}
	if err := r.ensureInitialized(); err != nil {
		panic(err)
	}
	state := append([]byte(nil), block...)
	r.subBytes(state, false)
	r.shiftRows(state, false)
	r.mixColumns(state, false)
	r.addRoundKey(state, roundKey)
	return state
}

func (r *Rijndael) Encrypt(block []byte) []byte {
	result, err := r.EncryptBlock(block)
	if err != nil {
		panic(err)
	}
	return result
}
func (r *Rijndael) Decrypt(block []byte) []byte {
	result, err := r.DecryptBlock(block)
	if err != nil {
		panic(err)
	}
	return result
}
func (r *Rijndael) EncryptBlock(block []byte) ([]byte, error) {
	if len(block) != r.BlockSize() {
		return nil, fmt.Errorf("неверная длина блока: %d", len(block))
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.roundKeys) == 0 {
		return nil, fmt.Errorf("сначала вызовите SetKey")
	}
	nr := len(r.roundKeys) - 1
	state := append([]byte(nil), block...)
	r.addRoundKey(state, r.roundKeys[0])
	var roundFunction RoundFunction = r
	for round := 1; round < nr; round++ {
		state = roundFunction.Apply(state, r.roundKeys[round])
	}
	r.subBytes(state, false)
	r.shiftRows(state, false)
	r.addRoundKey(state, r.roundKeys[nr])
	return state, nil
}
func (r *Rijndael) DecryptBlock(block []byte) ([]byte, error) {
	if len(block) != r.BlockSize() {
		return nil, fmt.Errorf("неверная длина блока: %d", len(block))
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.roundKeys) == 0 {
		return nil, fmt.Errorf("сначала вызовите SetKey")
	}
	nr := len(r.roundKeys) - 1
	state := append([]byte(nil), block...)
	r.addRoundKey(state, r.roundKeys[nr])
	for round := nr - 1; round > 0; round-- {
		r.shiftRows(state, true)
		r.subBytes(state, true)
		r.addRoundKey(state, r.roundKeys[round])
		r.mixColumns(state, true)
	}
	r.shiftRows(state, true)
	r.subBytes(state, true)
	r.addRoundKey(state, r.roundKeys[0])
	return state, nil
}
