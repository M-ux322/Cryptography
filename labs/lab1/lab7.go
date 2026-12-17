package main

// import (
// 	"crypto/rand"
// 	"fmt"
// 	"os"
// )

// func main() {
// 	fmt.Println("=== Демонстрация DEAL (пункт 7) ===")

// 	key := []byte("1234567890123456")

// 	modes := []struct {
// 		name string
// 		mode CipherMode
// 	}{
// 		{"ECB", ECB},
// 		{"CBC", CBC},
// 		{"PCBC", PCBC},
// 		{"CFB", CFB},
// 		{"OFB", OFB},
// 		{"CTR", CTR},
// 		{"RandomDelta", RandomDelta},
// 	}

// 	iv := []byte{
//     1, 2, 3, 4, 5, 6, 7, 8,
//     9, 10, 11, 12, 13, 14, 15, 16,
// 	}

// 	fmt.Println("\n=== Тест 1: псевдослучайные байты (16-байтные блоки) ===")
// 	randomData := make([]byte, 1024)
// 	_, _ = rand.Read(randomData)
// 	fmt.Printf("Данные: %d байт\n\n", len(randomData))

// 	for _, m := range modes {
// 		deal := NewDEAL()
// 		deal.SetKey(key)

// 		ctx, err := NewCipherContext(deal, m.mode, PKCS7, iv, 16)
// 		if err != nil {
// 			fmt.Printf("[%s] Ошибка контекста: %v\n", m.name, err)
// 			continue
// 		}

// 		encrypted, err := ctx.EncryptData(randomData)
// 		if err != nil {
// 			fmt.Printf("[%s] Ошибка шифрования: %v\n", m.name, err)
// 			continue
// 		}

// 		decrypted, err := ctx.DecryptData(encrypted)
// 		if err != nil {
// 			fmt.Printf("[%s] Ошибка дешифрования: %v\n", m.name, err)
// 			continue
// 		}

// 		if string(decrypted) == string(randomData) {
// 			fmt.Printf("[%s] ✅ OK (шифр: %d байт)\n", m.name, len(encrypted))
// 		} else {
// 			fmt.Printf("[%s] ❌ FAIL\n", m.name)
// 		}
// 	}

// 	fmt.Println("\n=== Тест 2: файлы ===")
// 	testFiles := []string{"test.txt", "test.jpg", "test.mp3", "test.go"}

// 	if _, err := os.Stat("test.txt"); os.IsNotExist(err) {
// 		os.WriteFile("test.txt", []byte("Привет мир! Это тест DEAL."), 0644)
// 	}

// 	for _, file := range testFiles {
// 		if _, err := os.Stat(file); os.IsNotExist(err) {
// 			fmt.Printf("[%s] файл не найден, пропускаем\n", file)
// 			continue
// 		}

// 		deal := NewDEAL()
// 		deal.SetKey(key)
// 		ctx, _ := NewCipherContext(deal, CBC, PKCS7, iv, 16)

// 		encFile := file + ".enc"
// 		decFile := file + ".dec"

// 		if err := ctx.EncryptFile(file, encFile); err != nil {
// 			fmt.Printf("[%s] Ошибка шифрования: %v\n", file, err)
// 			continue
// 		}

// 		if err := ctx.DecryptFile(encFile, decFile); err != nil {
// 			fmt.Printf("[%s] Ошибка дешифрования: %v\n", file, err)
// 			continue
// 		}

// 		orig, _ := os.ReadFile(file)
// 		dec, _ := os.ReadFile(decFile)

// 		if string(orig) == string(dec) {
// 			fmt.Printf("[%s] ✅ OK (%d байт)\n", file, len(orig))
// 		} else {
// 			fmt.Printf("[%s] ❌ FAIL\n", file)
// 		}

// 		os.Remove(encFile)
// 		os.Remove(decFile)
// 	}

// 	fmt.Println("\n=== Тест 3: асинхронность ===")
// 	deal := NewDEAL()
// 	deal.SetKey(key)
// 	ctx, _ := NewCipherContext(deal, CBC, PKCS7, iv, 16)

// 	data := []byte("асинхронный тест DEAL (16 байт)")
// 	ch := ctx.EncryptDataAsync(data)
// 	fmt.Println("Шифрование запущено...")
// 	result := <-ch
// 	if result.Err != nil {
// 		fmt.Println("Ошибка:", result.Err)
// 	} else {
// 		fmt.Printf("Асинхронный результат: %d байт\n", len(result.Data))
// 	}
// }