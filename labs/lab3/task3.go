package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"time"
)

var modes = []CipherMode{ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta}
var paddings = []PaddingMode{PKCS7, ANSIX923, ISO10126, Zeros}

func randomBytes(rng *rand.Rand, n int) []byte { b := make([]byte, n); _, _ = rng.Read(b); return b }

func newKeyedRijndael(key []byte, blockBits int, modulus byte) (*Rijndael, error) {
	c, err := NewRijndael(blockBits, modulus)
	if err != nil {
		return nil, err
	}
	if !validSize(len(key)) {
		return nil, fmt.Errorf("неверная длина ключа")
	}
	var cipher Cipher = c
	cipher.SetKey(key)
	return c, nil
}

func demoGF() error {
	g := GFService{}
	fmt.Println("=== Задание 1. Арифметика GF(2^8) ===")
	fmt.Printf("Сложение: 57 XOR 83 = %02X\n", g.Add(0x57, 0x83))
	v, err := g.Multiply(0x57, 0x83, 0x1b)
	if err != nil {
		return err
	}
	fmt.Printf("Умножение по 0x11B: 57 * 83 = %02X\n", v)
	inverse, err := g.Inverse(0x53, 0x1b)
	if err != nil {
		return err
	}
	fmt.Printf("Обратный к 53: %02X\n", inverse)
	if v != 0xc1 || inverse != 0xca {
		return fmt.Errorf("ошибка контрольного примера GF")
	}
	fmt.Printf("0x11B неприводим: %t; 0x101 неприводим: %t\n", g.IsIrreducible(0x1b), g.IsIrreducible(0x01))
	all := g.IrreduciblePolynomials()
	fmt.Printf("Неприводимых полиномов: %d\n", len(all))
	if len(all) != 30 {
		return fmt.Errorf("ожидалось 30 полиномов")
	}
	for i, m := range all {
		fmt.Printf("%03X ", 0x100|uint16(m))
		if (i+1)%10 == 0 {
			fmt.Println()
		}
	}
	for _, m := range all {
		for a := 1; a < 256; a++ {
			inv, e := g.Inverse(byte(a), m)
			if e != nil {
				return e
			}
			p, e := g.Multiply(byte(a), inv, m)
			if e != nil || p != 1 {
				return fmt.Errorf("ошибка обращения в поле")
			}
		}
	}
	if _, err = g.Multiply(0x57, 0x83, 0x01); err != nil {
		fmt.Println("Перехвачена ошибка умножения:", err)
	} else {
		return fmt.Errorf("не обнаружен приводимый модуль")
	}
	if _, err = g.Inverse(0x53, 0x01); err != nil {
		fmt.Println("Перехвачена ошибка обращения:", err)
	} else {
		return fmt.Errorf("не обнаружен приводимый модуль")
	}
	if _, err = g.Inverse(0, 0x1b); err != nil {
		fmt.Println("Перехвачена ошибка обращения нуля:", err)
	} else {
		return fmt.Errorf("не обнаружен нулевой элемент")
	}
	f := big.NewInt(1)
	for _, p := range []int64{3, 3, 7, 11} {
		f = polyMultiply(f, big.NewInt(p))
	}
	factors, err := g.Factor(f)
	if err != nil {
		return err
	}
	fmt.Printf("Разложение %s (0b%s):\n", polynomialString(f), f.Text(2))
	product := big.NewInt(1)
	for _, p := range factors {
		fmt.Printf("  (%s)\n", polynomialString(p))
		product = polyMultiply(product, p)
	}
	if product.Cmp(f) != 0 || len(factors) != 4 {
		return fmt.Errorf("ошибка разложения")
	}
	return nil
}

func fromHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
func demoRijndael() error {
	fmt.Println("\n=== Задание 2. Контрольные векторы AES ===")
	plain := fromHex("00112233445566778899aabbccddeeff")
	vectors := []struct{ key, want string }{
		{"000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"},
		{"000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"},
		{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"},
	}
	for _, v := range vectors {
		c, err := newKeyedRijndael(fromHex(v.key), 128, 0x1b)
		if err != nil {
			return err
		}
		enc, err := c.EncryptBlock(plain)
		if err != nil {
			return err
		}
		dec, err := c.DecryptBlock(enc)
		if err != nil {
			return err
		}
		if !bytes.Equal(enc, fromHex(v.want)) || !bytes.Equal(dec, plain) {
			return fmt.Errorf("контрольный вектор не совпал")
		}
		fmt.Printf("AES-%d: %x — OK\n", len(v.key)*4, enc)
	}
	return nil
}

func demoRandom(rng *rand.Rand) error {
	fmt.Println("\n=== Задание 3. Псевдослучайные последовательности ===")
	count := 0
	for _, m := range (GFService{}).IrreduciblePolynomials() {
		for _, blockBits := range []int{128, 192, 256} {
			for _, keyBits := range []int{128, 192, 256} {
				c, err := newKeyedRijndael(randomBytes(rng, keyBits/8), blockBits, m)
				if err != nil {
					return err
				}
				for _, mode := range modes {
					for _, padding := range paddings {
						for _, length := range []int{0, 1, c.BlockSize(), 2*c.BlockSize() + 3} {
							data := randomBytes(rng, length)
							if length > 0 {
								data[length-1] = 0
							}
							var iv []byte
							if mode != ECB {
								iv = randomBytes(rng, c.BlockSize())
							}
							ctx, err := NewCipherContext(c, mode, padding, iv, c.BlockSize(), rng.Uint64()|1)
							if err != nil {
								return err
							}
							encrypted := <-ctx.EncryptDataAsync(data)
							if encrypted.Err != nil {
								return encrypted.Err
							}
							decrypted := <-ctx.DecryptDataAsync(encrypted.Data)
							if decrypted.Err != nil {
								return decrypted.Err
							}
							dec := decrypted.Data
							if !bytes.Equal(data, dec) {
								return fmt.Errorf("несовпадение: %03X %d/%d %s %s", 0x100|uint16(m), blockBits, keyBits, mode, padding)
							}
							count++
						}
					}
				}
			}
		}
	}
	fmt.Printf("Успешных проверок: %d (30 модулей, 9 сочетаний размеров, 7 режимов, 4 набивки, 4 длины).\n", count)
	c, err := newKeyedRijndael(randomBytes(rng, 24), 256, 0x1d)
	if err != nil {
		return err
	}
	data, iv := randomBytes(rng, 35), randomBytes(rng, c.BlockSize())
	ctx, err := NewCipherContext(c, CBC, PKCS7, iv, c.BlockSize())
	if err != nil {
		return err
	}
	encrypted := <-ctx.EncryptDataAsync(data)
	if encrypted.Err != nil {
		return encrypted.Err
	}
	decrypted := <-ctx.DecryptDataAsync(encrypted.Data)
	if decrypted.Err != nil {
		return decrypted.Err
	}
	enc, dec := encrypted.Data, decrypted.Data
	fmt.Printf("Пример CBC/PKCS7, блок 256, ключ 192, модуль 0x11D:\n  Исходные: %x\n  Шифртекст: %x\n  Расшифр.: %x\n", data, enc, dec)
	return nil
}

func createSamples(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	txt := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(txt, []byte("Лабораторная работа №3. Проверка Rijndael.\n"), 0644); err != nil {
		return nil, err
	}
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			img.Set(x, y, color.RGBA{uint8(x * 8), uint8(y * 8), 128, 255})
		}
	}
	pic := filepath.Join(dir, "sample.png")
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, img); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pic, pngData.Bytes(), 0644); err != nil {
		return nil, err
	}
	wav := filepath.Join(dir, "sample.wav")
	const rate = 8000
	const samples = 2000
	const dataSize = samples * 2
	var b bytes.Buffer
	write16 := func(v uint16) { var a [2]byte; binary.LittleEndian.PutUint16(a[:], v); b.Write(a[:]) }
	write32 := func(v uint32) { var a [4]byte; binary.LittleEndian.PutUint32(a[:], v); b.Write(a[:]) }
	b.WriteString("RIFF")
	write32(36 + dataSize)
	b.WriteString("WAVEfmt ")
	write32(16)
	write16(1)
	write16(1)
	write32(rate)
	write32(rate * 2)
	write16(2)
	write16(16)
	b.WriteString("data")
	write32(dataSize)
	for i := 0; i < samples; i++ {
		write16(uint16(int16(8000 * math.Sin(2*math.Pi*440*float64(i)/rate))))
	}
	if err := os.WriteFile(wav, b.Bytes(), 0644); err != nil {
		return nil, err
	}
	return []string{txt, pic, wav}, nil
}

func demoFiles(rng *rand.Rand, paths []string) error {
	fmt.Println("\n=== Задание 3. Шифрование файлов ===")
	dir := "lab3_demo"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if len(paths) == 0 {
		var err error
		paths, err = createSamples(dir)
		if err != nil {
			return err
		}
		if _, err := os.Stat("test.txt"); err == nil {
			paths = append(paths, "test.txt")
		}
	}
	configs := []struct {
		mode       CipherMode
		padding    PaddingMode
		block, key int
		mod        byte
	}{
		{ECB, PKCS7, 128, 128, 0x1b}, {CBC, ANSIX923, 192, 256, 0x1d}, {PCBC, ISO10126, 256, 192, 0x2b},
		{CFB, Zeros, 128, 256, 0x1b}, {OFB, PKCS7, 192, 128, 0x1d}, {CTR, ISO10126, 256, 256, 0x2b}, {RandomDelta, ANSIX923, 256, 128, 0x1d},
	}
	for i, source := range paths {
		original, err := os.ReadFile(source)
		if err != nil {
			return err
		}
		for _, cfg := range configs {
			key := randomBytes(rng, cfg.key/8)
			c, err := newKeyedRijndael(key, cfg.block, cfg.mod)
			if err != nil {
				return err
			}
			var iv []byte
			if cfg.mode != ECB {
				iv = randomBytes(rng, c.BlockSize())
			}
			name := fmt.Sprintf("%d_%s_%s", i, cfg.mode, filepath.Base(source))
			encrypted := filepath.Join(dir, name+".enc")
			decrypted := filepath.Join(dir, "decrypted_"+name)
			delta := rng.Uint64() | 1
			ctx, err := NewCipherContext(c, cfg.mode, cfg.padding, iv, c.BlockSize(), delta)
			if err != nil {
				return err
			}
			if err = <-ctx.EncryptFileAsync(source, encrypted); err != nil {
				return err
			}
			if err = <-ctx.DecryptFileAsync(encrypted, decrypted); err != nil {
				return err
			}
			restored, err := os.ReadFile(decrypted)
			if err != nil {
				return err
			}
			if !bytes.Equal(original, restored) {
				return fmt.Errorf("файл %s не восстановлен", source)
			}
			settings := fmt.Sprintf("mode=%s\npadding=%s\nblockBits=%d\nkeyBits=%d\nmodulus=0x%02X\nkey=%x\niv=%x\ndelta=%d\n", cfg.mode, cfg.padding, cfg.block, cfg.key, cfg.mod, key, iv, delta)
			if err := os.WriteFile(encrypted+".params.txt", []byte(settings), 0600); err != nil {
				return err
			}
			fmt.Printf("%s: %s/%s, %d/%d бит, 0x%03X — OK (%d байт)\n", filepath.Base(source), cfg.mode, cfg.padding, cfg.block, cfg.key, 0x100|uint16(cfg.mod), len(original))
		}
	}
	fmt.Println("Зашифрованные и восстановленные файлы:", dir)
	return nil
}

func run() error {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	if err := demoGF(); err != nil {
		return err
	}
	if err := demoRijndael(); err != nil {
		return err
	}
	if err := demoRandom(rng); err != nil {
		return err
	}
	return demoFiles(rng, os.Args[1:])
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
