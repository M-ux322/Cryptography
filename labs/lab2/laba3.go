package main

import (
	"crypto/rand"
	"errors"
	"math/big"
)

type RSAPrimalityTest int

const (
	TestFermat RSAPrimalityTest = iota
	TestSolovayStrassen
	TestMillerRabin
)

type RSAPublicKey struct{ E, N *big.Int }
type RSAPrivateKey struct{ D, N *big.Int }
type RSAKeyPair struct {
	Public  RSAPublicKey
	Private RSAPrivateKey
	P, Q    *big.Int
}

type RSAKeyGenerator struct {
	test       PrimalityTest
	confidence float64
	primeBits  int
	theory     NumberTheoryService
}

type RSAService struct {
	Generator *RSAKeyGenerator
	Keys      *RSAKeyPair
	theory    NumberTheoryService
}

func NewRSAService(kind RSAPrimalityTest, confidence float64, primeBits int) (*RSAService, error) {
	if primeBits < 16 || primeBits > 4096 {
		return nil, errors.New("битовая длина p и q: от 16 до 4096")
	}
	test, err := buildTest(kind)
	if err != nil {
		return nil, err
	}
	if confidence < 0.5 || confidence >= 1 {
		return nil, errors.New("вероятность вне диапазона [0.5, 1)")
	}
	return &RSAService{Generator: &RSAKeyGenerator{test: test, confidence: confidence, primeBits: primeBits}}, nil
}

func randomOddCandidate(bits int) (*big.Int, error) {
	bytesCount := (bits + 7) / 8
	buf := make([]byte, bytesCount)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	extra := bytesCount*8 - bits
	buf[0] &= byte(0xff >> extra)
	v := new(big.Int).SetBytes(buf)
	v.SetBit(v, bits-1, 1)
	v.SetBit(v, 0, 1)
	return v, nil
}

func (g *RSAKeyGenerator) randomPrime() (*big.Int, error) {
	for attempts := 0; attempts < 100000; attempts++ {
		n, err := randomOddCandidate(g.primeBits)
		if err != nil {
			return nil, err
		}
		pass, err := g.test.Test(n, g.confidence)
		if err != nil {
			return nil, err
		}
		if pass {
			return n, nil
		}
	}
	return nil, errors.New("не удалось сгенерировать простое число")
}

func modularInverse(s NumberTheoryService, a, n *big.Int) (*big.Int, error) {
	gcd, x, _ := s.ExtendedGCD(a, n)
	if gcd.Cmp(big.NewInt(1)) != 0 {
		return nil, errors.New("нет обратного элемента")
	}
	return x.Mod(x, n), nil
}

func (g *RSAKeyGenerator) Generate() (*RSAKeyPair, error) {
	e := big.NewInt(65537
	minGap := new(big.Int).Lsh(big.NewInt(1), uint(g.primeBits-4))
	for attempts := 0; attempts < 10000; attempts++ {
		p, err := g.randomPrime()
		if err != nil {
			return nil, err
		}
		q, err := g.randomPrime()
		if err != nil {
			return nil, err
		}
		diff := new(big.Int).Abs(new(big.Int).Sub(p, q))
		if diff.Cmp(minGap) < 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		pm1 := new(big.Int).Sub(p, big.NewInt(1))
		qm1 := new(big.Int).Sub(q, big.NewInt(1))
		phi := new(big.Int).Mul(pm1, qm1)
		if g.theory.GCD(e, phi).Cmp(big.NewInt(1)) != 0 {
			continue
		}
		d, err := modularInverse(g.theory, e, phi)
		if err != nil {
			continue
		}
		root4 := new(big.Int).Sqrt(new(big.Int).Sqrt(n))
		threshold := new(big.Int).Div(root4, big.NewInt(3))
		if d.Cmp(threshold) <= 0 {
			continue
		}
		return &RSAKeyPair{
			Public:  RSAPublicKey{E: new(big.Int).Set(e), N: new(big.Int).Set(n)},
			Private: RSAPrivateKey{D: d, N: new(big.Int).Set(n)},
			P:       p, Q: q,
		}, nil
	}
	return nil, errors.New("не удалось создать ключ с защитными ограничениями")
}

func (r *RSAService) RegenerateKeys() error {
	pair, err := r.Generator.Generate()
	if err != nil {
		return err
	}
	r.Keys = pair
	return nil
}


func (r *RSAService) Encrypt(data []byte) ([]*big.Int, error) {
	if r.Keys == nil {
		return nil, errors.New("ключи не сгенерированы")
	}
	blocks := make([]*big.Int, 0, len(data))
	for _, b := range data {
		encrypted, err := r.theory.PowMod(big.NewInt(int64(b)), r.Keys.Public.E, r.Keys.Public.N)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, encrypted)
	}
	return blocks, nil
}

func (r *RSAService) Decrypt(blocks []*big.Int) ([]byte, error) {
	if r.Keys == nil {
		return nil, errors.New("ключи не сгенерированы")
	}
	result := make([]byte, 0, len(blocks))
	for _, block := range blocks {
		if block.Sign() < 0 || block.Cmp(r.Keys.Private.N) >= 0 {
			return nil, errors.New("шифроблок вне диапазона")
		}
		plain, err := r.theory.PowMod(block, r.Keys.Private.D, r.Keys.Private.N)
		if err != nil {
			return nil, err
		}
		if !plain.IsUint64() || plain.Uint64() > 255 {
			return nil, errors.New("дешифрованное значение не байт")
		}
		result = append(result, byte(plain.Uint64()))
	}
	return result, nil
}
