package algorithms

type Feistel struct {
	expander  KeyExpander
	round     RoundFunction
	roundKeys [][]byte
}

func NewFeistel(expander KeyExpander, round RoundFunction) *Feistel {
	return &Feistel{
		round:    round,
		expander: expander,
	}
}

func (f *Feistel) SetKey(key []byte) {
	f.roundKeys = f.expander.Expand(key)
}

func (f *Feistel) Encrypt(data []byte) []byte {
	halfSize := len(data) / 2

	L := make([]byte, halfSize)
	R := make([]byte, halfSize)
	copy(L, data[0:halfSize])
	copy(R, data[halfSize:])

	for _, roundKey := range f.roundKeys {
		fResult := f.round.Apply(R, roundKey)

		if len(fResult) != halfSize {
			tmp := make([]byte, halfSize)
			copy(tmp, fResult)
			fResult = tmp
		}

		newR := make([]byte, halfSize)
		for i := 0; i < halfSize; i++ {
			newR[i] = L[i] ^ fResult[i]
		}

		newL := make([]byte, halfSize)
		copy(newL, R)

		L, R = newL, newR
	}

	result := make([]byte, len(data))
	copy(result[0:halfSize], L)
	copy(result[halfSize:], R)
	return result
}

func (f *Feistel) Decrypt(data []byte) []byte {
	halfSize := len(data) / 2

	L := make([]byte, halfSize)
	R := make([]byte, halfSize)
	copy(L, data[0:halfSize])
	copy(R, data[halfSize:])

	for i := len(f.roundKeys) - 1; i >= 0; i-- {
		roundKey := f.roundKeys[i]
		fResult := f.round.Apply(L, roundKey)

		if len(fResult) != halfSize {
			tmp := make([]byte, halfSize)
			copy(tmp, fResult)
			fResult = tmp
		}

		newL := make([]byte, halfSize)
		for j := 0; j < halfSize; j++ {
			newL[j] = R[j] ^ fResult[j]
		}

		newR := make([]byte, halfSize)
		copy(newR, L)

		L, R = newL, newR
	}

	result := make([]byte, len(data))
	copy(result[0:halfSize], L)
	copy(result[halfSize:], R)
	return result
}

var _ Cipher = (*Feistel)(nil)
