package main

import (
	"Cryptography/algorithms"
	"encoding/hex"
	"fmt"
	"os"
)

func demo() error {
	plain := []byte("Основы криптографии")
	key, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		return err
	}
	for _, algorithm := range []algorithms.Algorithm{algorithms.LOKI97Algorithm, algorithms.MAGENTAAlgorithm} {
		encrypted, err := algorithms.SealFileData(plain, key, algorithm, algorithms.CBC, algorithms.PKCS7)
		if err != nil {
			return err
		}
		restored, err := algorithms.OpenFileData(encrypted, key)
		if err != nil {
			return err
		}
		fmt.Printf("%s (CBC, PKCS7): %d байт; восстановлено %q\n", algorithm, len(encrypted), restored)
	}
	return nil
}

func main() {
	if err := demo(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
