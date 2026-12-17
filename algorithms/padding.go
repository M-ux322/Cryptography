package algorithms

import (
	"crypto/rand"
	"fmt"
)

type PaddingMode int

const (
	Zeros PaddingMode = iota
	ANSIX923
	PKCS7
	ISO10126
)

func padZeros(data []byte, bs int) []byte {
	if len(data)%bs == 0 {
		return data
	}
	padLen := bs - len(data)%bs
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	return padded
}

func padANSIX923(data []byte, bs int) []byte {
	padLen := bs - len(data)%bs
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	padded[len(padded)-1] = byte(padLen)
	return padded
}

func padPKCS7(data []byte, bs int) []byte {
	padLen := bs - len(data)%bs
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	for i := 0; i < padLen; i++ {
		padded[len(padded)-i-1] = byte(padLen)
	}
	return padded
}

func padISO10126(data []byte, bs int) ([]byte, error) {
	padLen := bs - len(data)%bs
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	if _, err := rand.Read(padded[len(data) : len(padded)-1]); err != nil {
		return nil, err
	}
	padded[len(padded)-1] = byte(padLen)
	return padded, nil
}

func unpadChecked(data []byte, bs int, mode PaddingMode) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("нет набивки")
	}
	n := int(data[len(data)-1])
	if n < 1 || n > bs || n > len(data) {
		return nil, fmt.Errorf("неверная длина набивки")
	}
	for _, b := range data[len(data)-n : len(data)-1] {
		if (mode == PKCS7 && b != byte(n)) || (mode == ANSIX923 && b != 0) {
			return nil, fmt.Errorf("неверная набивка")
		}
	}
	return data[:len(data)-n], nil
}
