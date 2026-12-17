package algorithms

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFileFormat(t *testing.T) {
	samples := [][]byte{nil, []byte("текст"), {0xff, 4, 0, 0}, make([]byte, 32)}
	for _, a := range []Algorithm{LOKI97Algorithm, MAGENTAAlgorithm} {
		for mode := ECB; mode <= RandomDelta; mode++ {
			for pad := Zeros; pad <= ISO10126; pad++ {
				for _, plain := range samples {
					key := make([]byte, 24)
					data, err := SealFileData(plain, key, a, mode, pad)
					if err != nil {
						t.Fatal(err)
					}
					got, err := OpenFileData(data, key)
					if err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("%s %s %s: %X %v", a, mode, pad, got, err)
					}
					if _, err = OpenFileData(data[:len(data)-1], key); err == nil {
						t.Fatal("принят усечённый файл")
					}
				}
			}
		}
	}
}

func TestAsyncFile(t *testing.T) {
	dir := t.TempDir()
	var err error
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "input.bin")
	encrypted := filepath.Join(dir, "output.enc")
	restored := filepath.Join(dir, "restored.bin")
	plain := []byte{255, 0, 1, 0, 0}
	if err = WriteNewFile(source, plain); err != nil {
		t.Fatal(err)
	}
	c, err := NewMAGENTA(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := NewCipherContext(c, CBC, Zeros, make([]byte, BlockSize), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-ctx.EncryptFileAsync(source, encrypted); err != nil {
		t.Fatal(err)
	}
	if err = <-ctx.DecryptFileAsync(encrypted, restored); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(restored)
	if err != nil || !bytes.Equal(plain, actual) {
		t.Fatalf("%X %v", actual, err)
	}
	if err = <-ctx.DecryptFileAsync(encrypted, restored); err == nil {
		t.Fatal("файл перезаписан")
	}
}
