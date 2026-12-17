package main

import (
	"errors"
	"fmt"
	"math/big"
)

type ContinuedFraction struct{ Numerator, Denominator *big.Int }
type WienerResult struct {
	Found       bool
	D           *big.Int
	Phi         *big.Int
	Convergents []ContinuedFraction
}

type WienerAttackService struct{}

func (WienerAttackService) Attack(pub RSAPublicKey) (*WienerResult, error) {
	if pub.N.Sign() <= 0 || pub.E.Sign() <= 0 || pub.E.Cmp(pub.N) >= 0 {
		return nil, errors.New("некорректный открытый ключ")
	}
	result := &WienerResult{Convergents: []ContinuedFraction{}}
	numerator, denominator := new(big.Int).Set(pub.E), new(big.Int).Set(pub.N)
	prev2P, prev1P := big.NewInt(0), big.NewInt(1)
	prev2Q, prev1Q := big.NewInt(1), big.NewInt(0)
	one := big.NewInt(1)
	for denominator.Sign() != 0 {
		quotient, remainder := new(big.Int).QuoRem(numerator, denominator, new(big.Int))
		p := new(big.Int).Add(new(big.Int).Mul(quotient, prev1P), prev2P)
		q := new(big.Int).Add(new(big.Int).Mul(quotient, prev1Q), prev2Q)
		result.Convergents = append(result.Convergents, ContinuedFraction{new(big.Int).Set(p), new(big.Int).Set(q)})
		prev2P, prev1P = prev1P, p
		prev2Q, prev1Q = prev1Q, q
		numerator, denominator = denominator, remainder
		if p.Sign() == 0 || q.Cmp(one) <= 0 {
			continue
		}
		edMinus1 := new(big.Int).Sub(new(big.Int).Mul(pub.E, q), one)
		phi, mod := new(big.Int).QuoRem(edMinus1, p, new(big.Int))
		if mod.Sign() != 0 || phi.Sign() <= 0 {
			continue
		}
		sumPQ := new(big.Int).Add(new(big.Int).Sub(pub.N, phi), one)
		disc := new(big.Int).Sub(new(big.Int).Mul(sumPQ, sumPQ), new(big.Int).Mul(big.NewInt(4), pub.N))
		if disc.Sign() < 0 {
			continue
		}
		sqrtDisc := new(big.Int).Sqrt(disc)
		if new(big.Int).Mul(sqrtDisc, sqrtDisc).Cmp(disc) != 0 {
			continue
		}
		plus := new(big.Int).Add(sumPQ, sqrtDisc)
		minus := new(big.Int).Sub(sumPQ, sqrtDisc)
		if plus.Bit(0) != 0 || minus.Bit(0) != 0 {
			continue
		}
		factor1 := plus.Rsh(plus, 1)
		factor2 := minus.Rsh(minus, 1)
		if factor1.Cmp(one) <= 0 || factor2.Cmp(one) <= 0 || new(big.Int).Mul(factor1, factor2).Cmp(pub.N) != 0 {
			continue
		}
		result.Found, result.D, result.Phi = true, new(big.Int).Set(q), new(big.Int).Set(phi)
		return result, nil
	}
	return result, nil
}

func GenerateWienerVulnerableKeys(primeBits int, confidence float64) (*RSAKeyPair, error) {
	if primeBits < 12 {
		return nil, errors.New("для демонстрации нужно primeBits >= 12")
	}
	primality := NewMillerRabinTest()
	theory := NumberTheoryService{}
	generator := RSAKeyGenerator{test: primality, confidence: confidence, primeBits: primeBits}
	attack := WienerAttackService{}
	smallD := []int64{3, 5, 7, 11, 13, 17, 19, 23, 29, 31}
	for attempts := 0; attempts < 10000; attempts++ {
		p, err := generator.randomPrime()
		if err != nil {
			return nil, err
		}
		q, err := generator.randomPrime()
		if err != nil {
			return nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		limit := new(big.Int).Div(new(big.Int).Sqrt(new(big.Int).Sqrt(n)), big.NewInt(3))
		for _, candidate := range smallD {
			d := big.NewInt(candidate)
			if d.Cmp(limit) >= 0 || theory.GCD(d, phi).Cmp(big.NewInt(1)) != 0 {
				continue
			}
			e, err := modularInverse(theory, d, phi)
			if err != nil {
				continue
			}
			pair := &RSAKeyPair{Public: RSAPublicKey{E: e, N: new(big.Int).Set(n)}, Private: RSAPrivateKey{D: d, N: new(big.Int).Set(n)}, P: p, Q: q}
			recovered, err := attack.Attack(pair.Public)
			if err == nil && recovered.Found && recovered.D.Cmp(d) == 0 {
				return pair, nil
			}
		}
	}
	return nil, fmt.Errorf("не удалось получить уязвимую пару для %d бит", primeBits)
}
