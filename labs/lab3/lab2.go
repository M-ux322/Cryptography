package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"runtime"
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
	delta     uint64
}

func NewCipherContext(cipher Cipher, mode CipherMode, pad PaddingMode, invec []byte, extra ...interface{}) (*CipherContext, error) {
	blockSize := defaultBlockSize
	if c, ok := cipher.(interface{ BlockSize() int }); ok {
		blockSize = c.BlockSize()
	}
	if len(extra) > 0 {
		bs, ok := extra[0].(int)
		if !ok {
			return nil, fmt.Errorf("размер блока должен быть int")
		}
		blockSize = bs
	}
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("неверный размер блока")
	}
	if c, ok := cipher.(interface{ BlockSize() int }); ok && c.BlockSize() != blockSize {
		return nil, fmt.Errorf("размер блока контекста не совпадает с алгоритмом")
	}
	if mode < ECB || mode > RandomDelta || pad < Zeros || pad > ISO10126 {
		return nil, fmt.Errorf("неизвестный режим")
	}
	if mode != ECB && len(invec) != blockSize {
		return nil, fmt.Errorf("IV должен иметь длину блока")
	}
	delta := uint64(100) // как в первой лабораторной; можно задать через extra[1]
	if len(extra) > 1 {
		d, ok := extra[1].(uint64)
		if !ok || d == 0 {
			return nil, fmt.Errorf("delta должна быть ненулевым uint64")
		}
		delta = d
	}
	if len(extra) > 2 {
		return nil, fmt.Errorf("слишком много дополнительных параметров")
	}

	ctx := &CipherContext{
		cipher:    cipher,
		mode:      mode,
		pad:       pad,
		iv:        append([]byte(nil), invec...),
		delta:     delta,
		blockSize: blockSize,
	}
	return ctx, nil
}

// Ограничиваем количество goroutine при обработке больших файлов.
func parallelBlocks(count int, work func(int)) {
	workers := runtime.GOMAXPROCS(0)
	if workers > count {
		workers = count
	}
	if workers <= 1 {
		for i := 0; i < count; i++ {
			work(i)
		}
		return
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			for i := start; i < count; i += workers {
				work(i)
			}
		}(w)
	}
	wg.Wait()
}

func (ctx *CipherContext) encryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := start + bs
		block := data[start:end]
		encrypted := ctx.cipher.Encrypt(block)
		copy(res[start:end], encrypted)
	})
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

// Счётчик занимает весь блок (8, 16, 24 или 32 байта), а не только uint64.
// Значение: IV + index*delta по модулю 2^(8*blockSize).
func (ctx *CipherContext) counterBlock(index int, delta uint64) []byte {
	counter := new(big.Int).SetBytes(ctx.iv)
	step := new(big.Int).SetUint64(delta)
	step.Mul(step, new(big.Int).SetUint64(uint64(index)))
	counter.Add(counter, step)
	raw := counter.Bytes()
	if len(raw) > ctx.blockSize {
		raw = raw[len(raw)-ctx.blockSize:]
	}
	out := make([]byte, ctx.blockSize)
	copy(out[len(out)-len(raw):], raw)
	return out
}
func (ctx *CipherContext) encryptCounter(data []byte, delta uint64) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, len(data))
	parallelBlocks(len(data)/bs, func(index int) {
		start := index * bs
		gamma := ctx.cipher.Encrypt(ctx.counterBlock(index, delta))
		copy(res[start:start+bs], xorBlocks(data[start:start+bs], gamma))
	})
	return res, nil
}
func (ctx *CipherContext) encryptCTR(data []byte) ([]byte, error) { return ctx.encryptCounter(data, 1) }

// Сохраняем схему RandomDelta из первой лабы: гамма E(IV+i*delta).
func (ctx *CipherContext) encryptRandomDelta(data []byte) ([]byte, error) {
	return ctx.encryptCounter(data, ctx.delta)
}

func (ctx *CipherContext) decryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := start + bs
		block := data[start:end]
		decrypted := ctx.cipher.Decrypt(block)
		copy(res[start:end], decrypted)
	})
	return res, nil
}

func (ctx *CipherContext) decryptCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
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
	})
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

	parallelBlocks(countBlock, func(index int) {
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
	})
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

// Проверка длины и содержимого набивки.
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

func (ctx *CipherContext) EncryptData(data []byte) ([]byte, error) {
	var padded []byte
	switch ctx.pad {
	case Zeros:
		// Длина шифруется вместе с данными: исходные конечные нули не теряются.
		framed := make([]byte, 8+len(data))
		binary.BigEndian.PutUint64(framed, uint64(len(data)))
		copy(framed[8:], data)
		padded = padZeros(framed, ctx.blockSize)
	case ANSIX923:
		padded = padANSIX923(data, ctx.blockSize)
	case PKCS7:
		padded = padPKCS7(data, ctx.blockSize)
	case ISO10126:
		var err error
		padded, err = padISO10126(data, ctx.blockSize)
		if err != nil {
			return nil, err
		}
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
	if len(data) == 0 || len(data)%ctx.blockSize != 0 {
		return nil, fmt.Errorf("неверная длина шифртекста")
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
		if len(decrypted) < 8 {
			return nil, fmt.Errorf("нет исходной длины")
		}
		n := binary.BigEndian.Uint64(decrypted[:8])
		if n > uint64(len(decrypted)-8) || uint64(len(decrypted)-8)-n >= uint64(ctx.blockSize) {
			return nil, fmt.Errorf("неверная исходная длина")
		}
		end := 8 + int(n)
		for _, b := range decrypted[end:] {
			if b != 0 {
				return nil, fmt.Errorf("неверная нулевая набивка")
			}
		}
		return decrypted[8:end], nil
	case ANSIX923:
		return unpadChecked(decrypted, ctx.blockSize, ANSIX923)
	case PKCS7:
		return unpadChecked(decrypted, ctx.blockSize, PKCS7)
	case ISO10126:
		return unpadChecked(decrypted, ctx.blockSize, ISO10126)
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
	data = append([]byte(nil), data...)
	ch := make(chan CipherResult, 1)
	go func() {
		defer close(ch)
		result, err := ctx.EncryptData(data)
		ch <- CipherResult{Data: result, Err: err}
	}()
	return ch
}

func (ctx *CipherContext) DecryptDataAsync(data []byte) chan CipherResult {
	data = append([]byte(nil), data...)
	ch := make(chan CipherResult, 1)
	go func() {
		defer close(ch)
		result, err := ctx.DecryptData(data)
		ch <- CipherResult{Data: result, Err: err}
	}()
	return ch
}

func (ctx *CipherContext) EncryptFileAsync(inPath, outPath string) chan error {
	ch := make(chan error, 1)
	go func() {
		defer close(ch)
		ch <- ctx.EncryptFile(inPath, outPath)
	}()
	return ch
}

func (ctx *CipherContext) DecryptFileAsync(inPath, outPath string) chan error {
	ch := make(chan error, 1)
	go func() {
		defer close(ch)
		ch <- ctx.DecryptFile(inPath, outPath)
	}()
	return ch
}
func (m CipherMode) String() string {
	if m >= ECB && m <= RandomDelta {
		return [...]string{"ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RandomDelta"}[m]
	}
	return fmt.Sprintf("CipherMode(%d)", int(m))
}
func (p PaddingMode) String() string {
	if p >= Zeros && p <= ISO10126 {
		return [...]string{"Zeros", "ANSI X.923", "PKCS7", "ISO10126"}[p]
	}
	return fmt.Sprintf("PaddingMode(%d)", int(p))
}
