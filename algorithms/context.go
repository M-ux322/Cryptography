package algorithms

import (
	"encoding/binary"
	"fmt"
	"os"
)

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

func (ctx *CipherContext) EncryptData(data []byte) ([]byte, error) {
	var padded []byte
	switch ctx.pad {
	case Zeros:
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
	err = WriteNewFile(outPath, encrypt_data)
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
	err = WriteNewFile(outPath, encrypt_data)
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
