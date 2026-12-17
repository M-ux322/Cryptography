package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
)

type PrimalityTest interface {
	Test(n *big.Int, confidence float64) (bool, error)
}

type RoundChecker interface {
	CheckRound(n, a *big.Int) (bool, error)
}

type TestTemplate struct {
	theory     NumberTheoryService
	checker    RoundChecker
	errorBound float64
	name       string
}

func (t *TestTemplate) Test(n *big.Int, confidence float64) (bool, error) {
	if math.IsNaN(confidence) || confidence < 0.5 || confidence >= 1 {
		return false, errors.New("вероятность должна быть в диапазоне [0.5, 1)")
	}
	if n.Sign() < 0 || n.Cmp(big.NewInt(2)) < 0 {
		return false, nil
	}
	if n.Cmp(big.NewInt(2)) == 0 || n.Cmp(big.NewInt(3)) == 0 {
		return true, nil
	}
	if n.Bit(0) == 0 {
		return false, nil
	}

	rounds := int(math.Ceil(math.Log(1-confidence) / math.Log(t.errorBound)))
	if rounds < 1 {
		rounds = 1
	}
	if rounds > 1024 {
		return false, errors.New("слишком много раундов")
	}
	for i := 0; i < rounds; i++ {
		max := new(big.Int).Sub(n, big.NewInt(3))
		a, err := rand.Int(rand.Reader, max)
		if err != nil {
			return false, err
		}
		a.Add(a, big.NewInt(2))
		if t.theory.GCD(a, n).Cmp(big.NewInt(1)) != 0 {
			return false, nil
		}
		passed, err := t.checker.CheckRound(n, a)
		if err != nil {
			return false, err
		}
		if !passed {
			return false, nil
		}
	}
	return true, nil
}

type FermatTest struct{ TestTemplate }

func NewFermatTest() *FermatTest {
	t := &FermatTest{}
	t.TestTemplate = TestTemplate{checker: t, errorBound: 0.5, name: "Ферма"}
	return t
}
func (t *FermatTest) CheckRound(n, a *big.Int) (bool, error) {
	power, err := t.theory.PowMod(a, new(big.Int).Sub(n, big.NewInt(1)), n)
	return err == nil && power.Cmp(big.NewInt(1)) == 0, err
}

type SolovayStrassenTest struct{ TestTemplate }

func NewSolovayStrassenTest() *SolovayStrassenTest {
	t := &SolovayStrassenTest{}
	t.TestTemplate = TestTemplate{checker: t, errorBound: 0.5, name: "Соловея—Штрассена"}
	return t
}
func (t *SolovayStrassenTest) CheckRound(n, a *big.Int) (bool, error) {
	j, err := t.theory.Jacobi(a, n)
	if err != nil {
		return false, err
	}
	if j == 0 {
		return false, nil
	}
	x, err := t.theory.PowMod(a, new(big.Int).Rsh(new(big.Int).Sub(n, big.NewInt(1)), 1), n)
	if err != nil {
		return false, err
	}
	expected := big.NewInt(int64(j))
	expected.Mod(expected, n)
	return x.Cmp(expected) == 0, nil
}

type MillerRabinTest struct{ TestTemplate }

func NewMillerRabinTest() *MillerRabinTest {
	t := &MillerRabinTest{}
	t.TestTemplate = TestTemplate{checker: t, errorBound: 0.25, name: "Миллера—Рабина"}
	return t
}
func (t *MillerRabinTest) CheckRound(n, a *big.Int) (bool, error) {
	d := new(big.Int).Sub(n, big.NewInt(1))
	s := 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		s++
	}
	x, err := t.theory.PowMod(a, d, n)
	if err != nil {
		return false, err
	}
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(nMinus1) == 0 {
		return true, nil
	}
	for r := 1; r < s; r++ {
		x.Mod(new(big.Int).Mul(x, x), n)
		if x.Cmp(nMinus1) == 0 {
			return true, nil
		}
		if x.Cmp(big.NewInt(1)) == 0 {
			return false, nil
		}
	}
	return false, nil
}

func buildTest(kind RSAPrimalityTest) (PrimalityTest, error) {
	switch kind {
	case TestFermat:
		return NewFermatTest(), nil
	case TestSolovayStrassen:
		return NewSolovayStrassenTest(), nil
	case TestMillerRabin:
		return NewMillerRabinTest(), nil
	default:
		return nil, fmt.Errorf("неизвестный тест: %d", kind)
	}
}
