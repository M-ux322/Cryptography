package main

import (
	"bytes"
	"fmt"
	"math/big"
)

func verifyPrimitiveRoots(n int64) error {
	roots, err := FindPrimitiveRoots(n)
	if err != nil {
		return err
	}
	phi := eulerPhi(n)
	expected := int64(0)
	if hasPrimitiveRoot(n) {
		expected = eulerPhi(phi)
	}
	if int64(len(roots)) != expected {
		return fmt.Errorf("n=%d: найдено %d корней, ожидалось %d", n, len(roots), expected)
	}
	for i, root := range roots {
		if gcdInt64(root, n) != 1 {
			return fmt.Errorf("n=%d: число %d не взаимно просто с модулем", n, root)
		}
		if powModInt64(root, phi, n) != 1 {
			return fmt.Errorf("n=%d: для %d нарушено условие g^phi(n)=1", n, root)
		}
		for p := range factorizeInt64(phi) {
			if powModInt64(root, phi/p, n) == 1 {
				return fmt.Errorf("n=%d: число %d не является первообразным корнем", n, root)
			}
		}
		if i > 0 && roots[i-1] >= root {
			return fmt.Errorf("n=%d: корни повторяются или не отсортированы", n)
		}
	}
	return nil
}

func runTask1Tests() error {
	fmt.Println("=== Задание 1. Первообразные корни ===")
	examples := []int64{2, 4, 5, 8, 9, 10, 12, 15, 17, 25, 34, 100000}
	for _, n := range examples {
		if err := verifyPrimitiveRoots(n); err != nil {
			return err
		}
		roots, _ := FindPrimitiveRoots(n)
		if len(roots) == 0 {
			fmt.Printf("n=%d: первообразных корней нет — OK\n", n)
		} else {
			fmt.Printf("n=%d: корни %v — OK\n", n, roots)
		}
	}

	for n := int64(2); n <= 1000; n++ {
		if err := verifyPrimitiveRoots(n); err != nil {
			return err
		}
	}
	fmt.Println("Проверка всех модулей от 2 до 1000: OK")

	moduliWithRoots := int64(0)
	totalRoots := int64(0)
	for n := int64(2); n <= 100000; n++ {
		if hasPrimitiveRoot(n) {
			moduliWithRoots++
			totalRoots += eulerPhi(eulerPhi(n))
		}
	}
	fmt.Printf("Диапазон 2..100000: %d модулей имеют первообразные корни; всего корней по формуле: %d\n", moduliWithRoots, totalRoots)
	fmt.Println("Задание 1: все тесты пройдены")
	return nil
}

func runTask2Tests() error {
	fmt.Println()
	fmt.Println("=== Задание 2. Протокол Диффи — Хеллмана ===")
	tests := []struct {
		name      string
		keyLength int
	}{
		{name: "DES", keyLength: 8},
		{name: "Rijndael-128", keyLength: 16},
		{name: "Rijndael-192", keyLength: 24},
		{name: "Rijndael-256", keyLength: 32},
	}

	for _, test := range tests {
		p, q, g, err := dhParameters()
		if err != nil {
			return err
		}
		privateA, err := generatePrivateExponent(q)
		if err != nil {
			return err
		}
		privateB, err := generatePrivateExponent(q)
		if err != nil {
			return err
		}

		publicA := new(big.Int).Exp(g, privateA, p)
		publicB := new(big.Int).Exp(g, privateB, p)
		if err := validateDHPublic(publicA, p, q); err != nil {
			return err
		}
		if err := validateDHPublic(publicB, p, q); err != nil {
			return err
		}

		sharedA := new(big.Int).Exp(publicB, privateA, p)
		sharedB := new(big.Int).Exp(publicA, privateB, p)
		if sharedA.Cmp(sharedB) != 0 {
			return fmt.Errorf("%s: общие секреты участников не совпали", test.name)
		}

		keyA := deriveSymmetricKey(sharedA, p, test.keyLength)
		keyB := deriveSymmetricKey(sharedB, p, test.keyLength)
		if !bytes.Equal(keyA, keyB) {
			return fmt.Errorf("%s: полученные симметричные ключи не совпали", test.name)
		}
		fmt.Printf("%s, длина ключа %d бит: %X — OK\n", test.name, test.keyLength*8, keyA)
	}
	fmt.Println("Задание 2: все тесты пройдены")
	return nil
}

func main() {
	if err := runTask1Tests(); err != nil {
		fmt.Println("Ошибка задания 1:", err)
		return
	}
	if err := runTask2Tests(); err != nil {
		fmt.Println("Ошибка задания 2:", err)
		return
	}
	fmt.Println()
	fmt.Println("Все проверки успешно завершены")
}
