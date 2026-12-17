package main

import (
	"fmt"
	"math/big"
)

func main() {
	s := NumberTheoryService{}
	fmt.Println("=== ЗАДАНИЕ 1 ===")
	a, b := big.NewInt(48), big.NewInt(18)
	fmt.Println("НОД Евклида:", s.GCD(a, b))
	gcd, x, y := s.ExtendedGCD(a, b)
	fmt.Printf("Расширенный Евклид: gcd=%s, x=%s, y=%s (48*x+18*y)\n", gcd, x, y)
	fmt.Println("Бинарный НОД:", s.BinaryGCD(a, b))
	pow, _ := s.PowMod(big.NewInt(3), big.NewInt(13), big.NewInt(7))
	fmt.Println("3^13 mod 7:", pow)
	leg, _ := s.Legendre(big.NewInt(3), big.NewInt(7))
	jac, _ := s.Jacobi(big.NewInt(2), big.NewInt(15))
	fmt.Println("Лежандр (3/7):", leg, "Якоби (2/15):", jac)
	phi1, _ := s.EulerByDefinition(45)
	phi2, _ := s.EulerByFactorization(45)
	phi3, _ := s.EulerByDFT(45)
	lambda, _ := s.Carmichael(45)
	fmt.Printf("phi(45) по определению=%d, факторизации=%d, ДПФ=%d; lambda(45)=%d\n", phi1, phi2, phi3, lambda)

	fmt.Println("\n=== ЗАДАНИЕ 2 ===")
	checks := []struct {
		Name string
		Test PrimalityTest
	}{
		{"Ферма", NewFermatTest()},
		{"Соловей—Штрассен", NewSolovayStrassenTest()},
		{"Миллер—Рабин", NewMillerRabinTest()},
	}
	for _, check := range checks {
		fmt.Printf("%s:\n", check.Name)
		for _, value := range []int64{13, 15, 561} {
			result, err := check.Test.Test(big.NewInt(value), 0.99)
			if err != nil {
				panic(err)
			}
			fmt.Printf("  %d -> вероятно простое: %v\n", value, result)
		}
	}
	fmt.Println("Примечание: у Ферма параметр 0.99 не гарантирует 99% надёжности.")

	fmt.Println("\n=== ЗАДАНИЕ 3 ===")
	rsa, err := NewRSAService(TestMillerRabin, 0.999, 24)
	if err != nil {
		panic(err)
	}
	if err := rsa.RegenerateKeys(); err != nil {
		panic(err)
	}
	fmt.Printf("RSA: p=%s q=%s; n=%s, e=%s, d=%s\n", rsa.Keys.P, rsa.Keys.Q, rsa.Keys.Public.N, rsa.Keys.Public.E, rsa.Keys.Private.D)
	message := "Привет, RSA!"
	cipher, err := rsa.Encrypt([]byte(message))
	if err != nil {
		panic(err)
	}
	decoded, err := rsa.Decrypt(cipher)
	if err != nil {
		panic(err)
	}
	fmt.Println("Исходный текст:", message)
	fmt.Println("Шифроблоки:", cipher)
	fmt.Println("Расшифрованный текст:", string(decoded))

	fmt.Println("\n=== ЗАДАНИЕ 4: АТАКА ВИНЕРА ===")
	attack := WienerAttackService{}
	safeResult, err := attack.Attack(rsa.Keys.Public)
	if err != nil {
		panic(err)
	}
	fmt.Println("Атака Винера на обычный ключ, успех:", safeResult.Found)
	weak, err := GenerateWienerVulnerableKeys(20, 0.999)
	if err != nil {
		panic(err)
	}
	weakResult, err := attack.Attack(weak.Public)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Уязвимый ключ: n=%s e=%s (секретное d=%s)\n", weak.Public.N, weak.Public.E, weak.Private.D)
	fmt.Printf("Винер: найдено=%v, d=%s, phi=%s\n", weakResult.Found, weakResult.D, weakResult.Phi)
	fmt.Print("Подходящие дроби e/n: ")
	for _, frac := range weakResult.Convergents {
		fmt.Printf("%s/%s ", frac.Numerator, frac.Denominator)
	}
	fmt.Println()
}
