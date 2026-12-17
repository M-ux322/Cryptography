package algorithms

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
)

type Algorithm byte

const (
	LOKI97Algorithm Algorithm = iota + 1
	MAGENTAAlgorithm
)

func (a Algorithm) String() string {
	switch a {
	case LOKI97Algorithm:
		return "LOKI97"
	case MAGENTAAlgorithm:
		return "MAGENTA"
	default:
		return fmt.Sprintf("Algorithm(%d)", a)
	}
}

func NewCipher(a Algorithm, key []byte) (Cipher, error) {
	switch a {
	case LOKI97Algorithm:
		return NewLOKI97(key)
	case MAGENTAAlgorithm:
		return NewMAGENTA(key)
	default:
		return nil, fmt.Errorf("неизвестный алгоритм")
	}
}

func NewCipherContext(cipher Cipher, mode CipherMode, pad PaddingMode, iv []byte, delta uint64) (*CipherContext, error) {
	c, ok := cipher.(interface{ BlockSize() int })
	if !ok || c.BlockSize() < 1 || c.BlockSize() > 255 {
		return nil, fmt.Errorf("неверный размер блока")
	}
	if mode < ECB || mode > RandomDelta || pad < Zeros || pad > ISO10126 {
		return nil, fmt.Errorf("неизвестный режим или набивка")
	}
	if (mode == ECB && len(iv) != 0) || (mode != ECB && len(iv) != c.BlockSize()) {
		return nil, fmt.Errorf("неверная длина IV")
	}
	if mode == RandomDelta && delta == 0 {
		return nil, fmt.Errorf("delta должна быть ненулевой")
	}
	return &CipherContext{cipher: cipher, mode: mode, pad: pad, iv: append([]byte(nil), iv...), blockSize: c.BlockSize(), delta: delta}, nil
}

const headerSize = 40
const fileMagic = "MAI1"

type FileInfo struct {
	Algorithm Algorithm
	Mode      CipherMode
	Padding   PaddingMode
	KeySize   int
	Length    uint64
	IV        []byte
	Delta     uint64
}

func InspectFile(data []byte) (FileInfo, error) {
	if len(data) < headerSize || string(data[:4]) != fileMagic {
		return FileInfo{}, fmt.Errorf("неизвестный формат зашифрованного файла")
	}
	info := FileInfo{
		Algorithm: Algorithm(data[4]), Mode: CipherMode(data[5]), Padding: PaddingMode(data[6]),
		KeySize: int(data[7]), Length: binary.BigEndian.Uint64(data[8:16]),
		Delta: binary.BigEndian.Uint64(data[32:40]),
	}
	var zeroIV [BlockSize]byte
	iv := [BlockSize]byte(data[16:32])
	if info.Mode != ECB {
		info.IV = iv[:]
	}
	if info.Algorithm < LOKI97Algorithm || info.Algorithm > MAGENTAAlgorithm || info.Mode > RandomDelta ||
		info.Padding > ISO10126 || !validKeySize(info.KeySize) || (info.Mode == ECB && iv != zeroIV) ||
		((info.Mode == RandomDelta) != (info.Delta != 0)) {
		return FileInfo{}, fmt.Errorf("некорректные параметры зашифрованного файла")
	}
	size := uint64(len(data) - headerSize)
	if info.Length > size {
		return FileInfo{}, fmt.Errorf("некорректная длина зашифрованного файла")
	}
	padded := (info.Length/BlockSize + 1) * BlockSize
	if info.Padding == Zeros {
		padded = (info.Length + 8 + BlockSize - 1) / BlockSize * BlockSize
	}
	if size != padded {
		return FileInfo{}, fmt.Errorf("некорректная длина шифртекста")
	}
	return info, nil
}

func SealFileData(data, key []byte, a Algorithm, mode CipherMode, pad PaddingMode) ([]byte, error) {
	cipher, err := NewCipher(a, key)
	if err != nil {
		return nil, err
	}
	header := make([]byte, headerSize)
	copy(header, fileMagic)
	header[4], header[5], header[6], header[7] = byte(a), byte(mode), byte(pad), byte(len(key))
	binary.BigEndian.PutUint64(header[8:16], uint64(len(data)))
	var iv []byte
	var delta uint64
	if mode != ECB {
		iv = header[16:32]
		if _, err = rand.Read(iv); err != nil {
			return nil, err
		}
	}
	if mode == RandomDelta {
		if _, err = rand.Read(header[32:40]); err != nil {
			return nil, err
		}
		delta = binary.BigEndian.Uint64(header[32:40]) | 1
		binary.BigEndian.PutUint64(header[32:40], delta)
	}
	ctx, err := NewCipherContext(cipher, mode, pad, iv, delta)
	if err != nil {
		return nil, err
	}
	encoded, err := ctx.EncryptData(data)
	if err != nil {
		return nil, err
	}
	return append(header, encoded...), nil
}

func OpenFileData(data, key []byte) ([]byte, error) {
	info, err := InspectFile(data)
	if err != nil {
		return nil, err
	}
	if len(key) != info.KeySize {
		return nil, fmt.Errorf("длина ключа не совпадает с параметрами файла")
	}
	cipher, err := NewCipher(info.Algorithm, key)
	if err != nil {
		return nil, err
	}
	ctx, err := NewCipherContext(cipher, info.Mode, info.Padding, info.IV, info.Delta)
	if err != nil {
		return nil, err
	}
	plain, err := ctx.DecryptData(data[headerSize:])
	if err != nil {
		return nil, err
	}
	if uint64(len(plain)) != info.Length {
		return nil, fmt.Errorf("исходная длина не совпадает")
	}
	return plain, nil
}

func WriteNewFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
