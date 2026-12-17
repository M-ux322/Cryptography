package main

import (
	"fmt"
	"sort"
	"strconv"
)

func gcdInt64(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		return -a
	}
	return a
}

func factorizeInt64(n int64) map[int64]int {
	factors := make(map[int64]int)
	for p := int64(2); p*p <= n; p++ {
		for n%p == 0 {
			factors[p]++
			n /= p
		}
	}
	if n > 1 {
		factors[n]++
	}
	return factors
}

func eulerPhi(n int64) int64 {
	if n == 1 {
		return 1
	}
	result := n
	for p := range factorizeInt64(n) {
		result = result / p * (p - 1)
	}
	return result
}

func powModInt64(a, exponent, modulus int64) int64 {
	result := int64(1)
	a %= modulus
	for exponent > 0 {
		if exponent&1 != 0 {
			result = result * a % modulus
		}
		a = a * a % modulus
		exponent >>= 1
	}
	return result
}

func hasPrimitiveRoot(n int64) bool {
	if n == 2 || n == 4 {
		return true
	}
	factors := factorizeInt64(n)
	if factors[2] > 1 {
		return false
	}
	oddPrimeCount := 0
	for p := range factors {
		if p != 2 {
			oddPrimeCount++
		}
	}
	return oddPrimeCount == 1
}

func findPrimitiveRoot(n, phi int64) (int64, bool) {
	phiFactors := factorizeInt64(phi)
	for g := int64(1); g < n; g++ {
		if gcdInt64(g, n) != 1 {
			continue
		}
		primitive := true
		for p := range phiFactors {
			if powModInt64(g, phi/p, n) == 1 {
				primitive = false
				break
			}
		}
		if primitive {
			return g, true
		}
	}
	return 0, false
}

func FindPrimitiveRoots(n int64) ([]int64, error) {
	if n < 2 || n > 100000 {
		return nil, fmt.Errorf("n должно находиться в диапазоне от 2 до 100000")
	}
	if !hasPrimitiveRoot(n) {
		return []int64{}, nil
	}
	phi := eulerPhi(n)
	g, ok := findPrimitiveRoot(n, phi)
	if !ok {
		return nil, fmt.Errorf("не удалось найти первообразный корень")
	}
	roots := make([]int64, 0, eulerPhi(phi))
	for i := int64(0); i < phi; i++ {
		if gcdInt64(i, phi) == 1 {
			roots = append(roots, powModInt64(g, i, n))
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i] < roots[j] })
	return roots, nil
}

func runRootsCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("использование: go run . roots <n>")
	}
	n, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("некорректное значение n")
	}
	roots, err := FindPrimitiveRoots(n)
	if err != nil {
		return err
	}
	if len(roots) == 0 {
		fmt.Printf("Для n = %d первообразных корней не существует\n", n)
		return nil
	}
	fmt.Printf("n = %d\n", n)
	fmt.Printf("phi(n) = %d\n", eulerPhi(n))
	fmt.Printf("Количество первообразных корней: %d\n", len(roots))
	fmt.Printf("Первообразные корни: %v\n", roots)
	return nil
}

func runRootsScanCommand(args []string) error {
	limit := int64(100000)
	if len(args) > 1 {
		return fmt.Errorf("использование: go run . roots-scan [limit]")
	}
	if len(args) == 1 {
		value, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil || value < 2 || value > 100000 {
			return fmt.Errorf("limit должен находиться в диапазоне от 2 до 100000")
		}
		limit = value
	}
	countModuli := int64(0)
	countRoots := int64(0)
	for n := int64(2); n <= limit; n++ {
		if hasPrimitiveRoot(n) {
			countModuli++
			countRoots += eulerPhi(eulerPhi(n))
		}
	}
	fmt.Printf("Проверены модули от 2 до %d\n", limit)
	fmt.Printf("Модулей, для которых существуют первообразные корни: %d\n", countModuli)
	fmt.Printf("Суммарное количество первообразных корней по всем таким модулям: %d\n", countRoots)
	return nil
}
