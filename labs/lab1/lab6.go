package main

type DESAdapter struct {
	des *DES
}

func NewDESAdapter() *DESAdapter {
	return &DESAdapter{
		des: NewDES(),
	}
}

func (a *DESAdapter) Apply(block []byte, roundKey []byte) []byte {
    if len(block) != 8 {
        panic("DESAdapter: размер блока должен быть 8 байт")
    }

    des := NewDES()
    des.SetKey(roundKey)

    return des.Encrypt(block)
}

type DEALKeyExpander struct{}

func (e *DEALKeyExpander) Expand(key []byte) [][]byte {
	if len(key) < 16 {
		padded := make([]byte, 16)
		copy(padded, key)
		key = padded
	}

	roundKeys := make([][]byte, 6)
	for i := 0; i < 6; i++ {
		roundKey := make([]byte, 8)
		if i%2 == 0 {
			copy(roundKey, key[0:8])
		} else {
			copy(roundKey, key[8:16])
		}
		roundKeys[i] = roundKey
	}

	return roundKeys
}

type DEAL struct {
	feistel *Feistel
}

func NewDEAL() *DEAL {
	return &DEAL{
		feistel: NewFeistel(&DEALKeyExpander{}, NewDESAdapter()),
	}
}

func (d *DEAL) SetKey(key []byte) {
	d.feistel.SetKey(key)
}

func (d *DEAL) Encrypt(block []byte) []byte {
	return d.feistel.Encrypt(block)
}

func (d *DEAL) Decrypt(block []byte) []byte {
	return d.feistel.Decrypt(block)
}

var _ Cipher = (*DEAL)(nil)