package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
)

const defaultBlockSize = 8

type KeyExpander interface {
	Expand(key []byte) [][]byte
}

type RoundFunction interface {
	Apply(block []byte, roundKey []byte) []byte
}

type Cipher interface {
	SetKey(key []byte)
	Encrypt(block []byte) []byte
	Decrypt(block []byte) []byte
}

type CipherMode int

const (
	ECB CipherMode = iota
	CBC
	PCBC
	CFB
	OFB
	CTR
	RandomDelta
)

type CipherResult struct {
	Data []byte
	Err  error
}

type CipherContext struct {
	cipher    Cipher
	mode      CipherMode
	pad       PaddingMode
	iv        []byte
	blockSize int
}

func NewCipherContext(cipher Cipher, mode CipherMode, pad PaddingMode, invec []byte, extra ...interface{}) (*CipherContext, error) {
	blockSize := defaultBlockSize
	if len(extra) > 0 {
		if bs, ok := extra[0].(int); ok {
			blockSize = bs
		}
	}
	ctx := &CipherContext{
		cipher:    cipher,
		mode:      mode,
		pad:       pad,
		iv:        invec,
		blockSize: blockSize,
	}
	return ctx, nil
}

func (ctx *CipherContext) encryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := start + bs
			block := data[start:end]
			encrypted := ctx.cipher.Encrypt(block)
			copy(res[start:end], encrypted)
		}(i)
	}

	wg.Wait()
	return res, nil
}

func xorBlocks(a, b []byte) []byte {
	res := make([]byte, len(a))
	for i := 0; i < len(a); i++ {
		res[i] = a[i] ^ b[i]
	}
	return res
}

func (ctx *CipherContext) encryptCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		xored := xorBlocks(prev, block)
		encrypted := ctx.cipher.Encrypt(xored)
		res = append(res, encrypted...)
		prev = encrypted
	}
	return res, nil
}

func (ctx *CipherContext) encryptPCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		xored := xorBlocks(prev, block)
		encrypted := ctx.cipher.Encrypt(xored)
		res = append(res, encrypted...)
		prev = xorBlocks(encrypted, block)
	}
	return res, nil
}

func (ctx *CipherContext) encryptCFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		encrypted := xorBlocks(block, gamma)
		res = append(res, encrypted...)
		prev = encrypted
	}
	return res, nil
}

func (ctx *CipherContext) encryptOFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		encrypted := xorBlocks(block, gamma)
		res = append(res, encrypted...)
		prev = gamma
	}
	return res, nil
}

func (ctx *CipherContext) encryptCTR(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	baseCounter := binary.BigEndian.Uint64(ctx.iv)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := start + bs
			block := data[start:end]

			counterValue := baseCounter + uint64(index)
			counterBlock := make([]byte, bs)
			binary.BigEndian.PutUint64(counterBlock, counterValue)

			gamma := ctx.cipher.Encrypt(counterBlock)
			encrypted := xorBlocks(block, gamma)
			copy(res[start:end], encrypted)
		}(i)
	}

	wg.Wait()
	return res, nil
}

func (ctx *CipherContext) encryptRandomDelta(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	baseCounter := binary.BigEndian.Uint64(ctx.iv)
	delta := uint64(100)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := start + bs
			block := data[start:end]

			counterValue := baseCounter + delta*uint64(index)
			counterBlock := make([]byte, bs)
			binary.BigEndian.PutUint64(counterBlock, counterValue)

			gamma := ctx.cipher.Encrypt(counterBlock)
			encrypted := xorBlocks(block, gamma)
			copy(res[start:end], encrypted)
		}(i)
	}

	wg.Wait()
	return res, nil
}

func (ctx *CipherContext) decryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := start + bs
			block := data[start:end]
			decrypted := ctx.cipher.Decrypt(block)
			copy(res[start:end], decrypted)
		}(i)
	}

	wg.Wait()
	return res, nil
}

func (ctx *CipherContext) decryptCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := start + bs
			block := data[start:end]
			decrypted := ctx.cipher.Decrypt(block)

			var prev []byte
			if index == 0 {
				prev = ctx.iv
			} else {
				prev = data[(index-1)*bs : index*bs]
			}
			xored := xorBlocks(prev, decrypted)
			copy(res[start:end], xored)
		}(i)
	}

	wg.Wait()
	return res, nil
}

func (ctx *CipherContext) decryptPCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		encrypted := data[i : i+bs]
		decrypted := ctx.cipher.Decrypt(encrypted)
		block := xorBlocks(prev, decrypted)
		res = append(res, block...)
		prev = xorBlocks(encrypted, block)
	}
	return res, nil
}

func (ctx *CipherContext) decryptCFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	var wg sync.WaitGroup
	wg.Add(countBlock)

	for i := 0; i < countBlock; i++ {
		go func(index int) {
			defer wg.Done()
			start := index * bs
			end := (index + 1) * bs
			encrypted := data[start:end]

			var prev []byte
			if index == 0 {
				prev = ctx.iv
			} else {
				prev = data[(index-1)*bs : index*bs]
			}

			gamma := ctx.cipher.Encrypt(prev)
			block := xorBlocks(encrypted, gamma)
			copy(res[start:end], block)
		}(i)
	}
	wg.Wait()
	return res, nil
}

func (ctx *CipherContext) decryptOFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		decrypted := xorBlocks(block, gamma)
		res = append(res, decrypted...)
		prev = gamma
	}
	return res, nil
}

func (ctx *CipherContext) decryptCTR(data []byte) ([]byte, error) {
	return ctx.encryptCTR(data)
}

func (ctx *CipherContext) decryptRandomDelta(data []byte) ([]byte, error) {
	return ctx.encryptRandomDelta(data)
}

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

func padISO10126(data []byte, bs int) []byte {
	padLen := bs - len(data)%bs
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	_, _ = rand.Read(padded[len(data) : len(padded)-1])
	padded[len(padded)-1] = byte(padLen)
	return padded
}

func unpadZeros(data []byte) []byte {
	i := len(data)
	for i > 0 && data[i-1] == 0 {
		i--
	}
	return data[:i]
}

func unpadANSIX923(data []byte, bs int) []byte {
	if len(data) == 0 {
		return data
	}
	index := int(data[len(data)-1])
	if index == 0 || index > bs || index > len(data) {
		return data
	}
	return data[:len(data)-index]
}

func unpadPKCS7(data []byte, bs int) []byte {
	if len(data) == 0 {
		return data
	}
	index := int(data[len(data)-1])
	if index == 0 || index > bs || index > len(data) {
		return data
	}
	for i := len(data) - index; i < len(data); i++ {
		if data[i] != byte(index) {
			return data
		}
	}
	return data[:len(data)-index]
}

func unpadISO10126(data []byte, bs int) []byte {
	if len(data) == 0 {
		return data
	}
	index := int(data[len(data)-1])
	if index == 0 || index > bs || index > len(data) {
		return data
	}
	return data[:len(data)-index]
}

func (ctx *CipherContext) EncryptData(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}

	var padded []byte
	switch ctx.pad {
	case Zeros:
		padded = padZeros(data, ctx.blockSize)
	case ANSIX923:
		padded = padANSIX923(data, ctx.blockSize)
	case PKCS7:
		padded = padPKCS7(data, ctx.blockSize)
	case ISO10126:
		padded = padISO10126(data, ctx.blockSize)
	default:
		return nil, fmt.Errorf("неизвестный режим набивки: %d", ctx.pad)
	}

	switch ctx.mode {
	case ECB:
		return ctx.encryptECB(padded)
	case CBC:
		return ctx.encryptCBC(padded)
	case PCBC:
		return ctx.encryptPCBC(padded)
	case CFB:
		return ctx.encryptCFB(padded)
	case OFB:
		return ctx.encryptOFB(padded)
	case CTR:
		return ctx.encryptCTR(padded)
	case RandomDelta:
		return ctx.encryptRandomDelta(padded)
	default:
		return nil, fmt.Errorf("неизвестный режим шифрования: %d", ctx.mode)
	}
}

func (ctx *CipherContext) EncryptFile(inPath, outPath string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("не удалось прочитать файл %s, ошибка: %w", inPath, err)
	}
	encrypt_data, err := ctx.EncryptData(data)
	if err != nil {
		return fmt.Errorf("ошибка шифрования: %w", err)
	}
	err = os.WriteFile(outPath, encrypt_data, 0644)
	if err != nil {
		return fmt.Errorf("не удалось записать данные в файл %s, ошибка: %w", outPath, err)
	}
	return nil
}

func (ctx *CipherContext) DecryptData(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return []byte{}, nil
	}

	var decrypted []byte
	var err error

	switch ctx.mode {
	case ECB:
		decrypted, err = ctx.decryptECB(data)
	case CBC:
		decrypted, err = ctx.decryptCBC(data)
	case PCBC:
		decrypted, err = ctx.decryptPCBC(data)
	case CFB:
		decrypted, err = ctx.decryptCFB(data)
	case OFB:
		decrypted, err = ctx.decryptOFB(data)
	case CTR:
		decrypted, err = ctx.decryptCTR(data)
	case RandomDelta:
		decrypted, err = ctx.decryptRandomDelta(data)
	default:
		return nil, fmt.Errorf("неизвестный режим дешифрования: %d", ctx.mode)
	}

	if err != nil {
		return nil, err
	}

	switch ctx.pad {
	case Zeros:
		return unpadZeros(decrypted), nil
	case ANSIX923:
		return unpadANSIX923(decrypted, ctx.blockSize), nil
	case PKCS7:
		return unpadPKCS7(decrypted, ctx.blockSize), nil
	case ISO10126:
		return unpadISO10126(decrypted, ctx.blockSize), nil
	default:
		return nil, fmt.Errorf("неизвестный режим набивки: %d", ctx.pad)
	}
}

func (ctx *CipherContext) DecryptFile(inPath, outPath string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("не удалось прочитать файл %s, ошибка: %w", inPath, err)
	}
	encrypt_data, err := ctx.DecryptData(data)
	if err != nil {
		return fmt.Errorf("ошибка дешифрования: %w", err)
	}
	err = os.WriteFile(outPath, encrypt_data, 0644)
	if err != nil {
		return fmt.Errorf("не удалось записать данные в файл %s, ошибка: %w", outPath, err)
	}
	return nil
}

func (ctx *CipherContext) EncryptDataAsync(data []byte) chan CipherResult {
	ch := make(chan CipherResult)
	go func() {
		result, err := ctx.EncryptData(data)
		ch <- CipherResult{Data: result, Err: err}
	}()
	return ch
}

func (ctx *CipherContext) DecryptDataAsync(data []byte) chan CipherResult {
	ch := make(chan CipherResult)
	go func() {
		result, err := ctx.DecryptData(data)
		ch <- CipherResult{Data: result, Err: err}
	}()
	return ch
}

func (ctx *CipherContext) EncryptFileAsync(inPath, outPath string) chan error {
	ch := make(chan error)
	go func() {
		ch <- ctx.EncryptFile(inPath, outPath)
	}()
	return ch
}

func (ctx *CipherContext) DecryptFileAsync(inPath, outPath string) chan error {
	ch := make(chan error)
	go func() {
		ch <- ctx.DecryptFile(inPath, outPath)
	}()
	return ch
}