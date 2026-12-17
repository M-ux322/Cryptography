package algorithms

import (
	"errors"
	"fmt"
	"math"
	"math/big"
)

type NumberTheoryService struct{}

func (NumberTheoryService) GCD(a, b *big.Int) *big.Int {
	x, y := new(big.Int).Abs(a), new(big.Int).Abs(b)
	for y.Sign() != 0 {
		x, y = y, new(big.Int).Mod(x, y)
	}
	return x
}

func (NumberTheoryService) ExtendedGCD(a, b *big.Int) (g, x, y *big.Int) {
	oldR, r := new(big.Int).Set(a), new(big.Int).Set(b)
	oldS, s := big.NewInt(1), big.NewInt(0)
	oldT, t := big.NewInt(0), big.NewInt(1)
	for r.Sign() != 0 {
		q := new(big.Int).Quo(oldR, r)
		oldR, r = r, new(big.Int).Sub(oldR, new(big.Int).Mul(q, r))
		oldS, s = s, new(big.Int).Sub(oldS, new(big.Int).Mul(q, s))
		oldT, t = t, new(big.Int).Sub(oldT, new(big.Int).Mul(q, t))
	}
	if oldR.Sign() < 0 {
		oldR.Neg(oldR)
		oldS.Neg(oldS)
		oldT.Neg(oldT)
	}
	return oldR, oldS, oldT
}

func (NumberTheoryService) BinaryGCD(a, b *big.Int) *big.Int {
	u, v := new(big.Int).Abs(a), new(big.Int).Abs(b)
	if u.Sign() == 0 {
		return v
	}
	if v.Sign() == 0 {
		return u
	}
	shift := 0
	for u.Bit(0) == 0 && v.Bit(0) == 0 {
		u.Rsh(u, 1)
		v.Rsh(v, 1)
		shift++
	}
	for u.Bit(0) == 0 {
		u.Rsh(u, 1)
	}
	for v.Sign() != 0 {
		for v.Bit(0) == 0 {
			v.Rsh(v, 1)
		}
		if u.Cmp(v) > 0 {
			u, v = v, u
		}
		v.Sub(v, u)
	}
	return u.Lsh(u, uint(shift))
}

func (NumberTheoryService) PowMod(base, exponent, modulus *big.Int) (*big.Int, error) {
	if modulus.Sign() <= 0 {
		return nil, errors.New("модуль должен быть положительным")
	}
	if exponent.Sign() < 0 {
		return nil, errors.New("отрицательная степень не поддерживается")
	}
	result := new(big.Int).Mod(big.NewInt(1), modulus)
	a := new(big.Int).Mod(base, modulus)
	e := new(big.Int).Set(exponent)
	for e.Sign() > 0 {
		if e.Bit(0) == 1 {
			result.Mod(new(big.Int).Mul(result, a), modulus)
		}
		a.Mod(new(big.Int).Mul(a, a), modulus)
		e.Rsh(e, 1)
	}
	return result, nil
}

func (NumberTheoryService) Jacobi(a, n *big.Int) (int, error) {
	if n.Sign() <= 0 || n.Bit(0) == 0 {
		return 0, errors.New("в символе Якоби знаменатель должен быть положительным нечётным")
	}
	x := new(big.Int).Mod(a, n)
	m := new(big.Int).Set(n)
	sign := 1
	for x.Sign() != 0 {
		for x.Bit(0) == 0 {
			x.Rsh(x, 1)
			mod8 := new(big.Int).And(m, big.NewInt(7)).Int64()
			if mod8 == 3 || mod8 == 5 {
				sign = -sign
			}
		}
		x, m = m, x
		if new(big.Int).And(x, big.NewInt(3)).Int64() == 3 &&
			new(big.Int).And(m, big.NewInt(3)).Int64() == 3 {
			sign = -sign
		}
		x.Mod(x, m)
	}
	if m.Cmp(big.NewInt(1)) != 0 {
		return 0, nil
	}
	return sign, nil
}

func (s NumberTheoryService) Legendre(a, p *big.Int) (int, error) {
	if p.Cmp(big.NewInt(3)) < 0 || p.Bit(0) == 0 {
		return 0, errors.New("p должно быть нечётным простым >= 3")
	}
	if new(big.Int).Mod(a, p).Sign() == 0 {
		return 0, nil
	}
	exp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	v, err := s.PowMod(a, exp, p)
	if err != nil {
		return 0, err
	}
	if v.Cmp(big.NewInt(1)) == 0 {
		return 1, nil
	}
	if v.Cmp(new(big.Int).Sub(p, big.NewInt(1))) == 0 {
		return -1, nil
	}
	return 0, errors.New("p не является простым или входные данные некорректны")
}

type PrimePower struct {
	Prime uint64
	Power uint64
}

func (NumberTheoryService) Factorize(n uint64) []PrimePower {
	factors := []PrimePower{}
	for d := uint64(2); d <= n/d; {
		if n%d == 0 {
			power := uint64(0)
			for n%d == 0 {
				n /= d
				power++
			}
			factors = append(factors, PrimePower{d, power})
		}
		if d == 2 {
			d = 3
		} else {
			d += 2
		}
	}
	if n > 1 {
		factors = append(factors, PrimePower{n, 1})
	}
	return factors
}

func (s NumberTheoryService) EulerByDefinition(n uint64) (uint64, error) {
	if n == 0 {
		return 0, errors.New("n должно быть >= 1")
	}
	count := uint64(0)
	nn := new(big.Int).SetUint64(n)
	for k := uint64(1); k <= n; k++ {
		if s.GCD(new(big.Int).SetUint64(k), nn).Cmp(big.NewInt(1)) == 0 {
			count++
		}
	}
	return count, nil
}

func (s NumberTheoryService) EulerByFactorization(n uint64) (uint64, error) {
	if n == 0 {
		return 0, errors.New("n должно быть >= 1")
	}
	result := n
	for _, f := range s.Factorize(n) {
		result = (result / f.Prime) * (f.Prime - 1)
	}
	return result, nil
}

func (s NumberTheoryService) EulerByDFT(n uint64) (uint64, error) {
	if n == 0 || n > 10000 {
		return 0, errors.New("для ДПФ используйте 1 <= n <= 10000")
	}
	total := 0.0
	nn := new(big.Int).SetUint64(n)
	for k := uint64(1); k <= n; k++ {
		gcd := s.GCD(new(big.Int).SetUint64(k), nn).Uint64()
		angle := 2 * math.Pi * float64(k) / float64(n)
		total += float64(gcd) * math.Cos(angle)
	}
	answer := math.Round(total)
	if answer < 0 || answer > float64(n) {
		return 0, fmt.Errorf("численная ошибка ДПФ: %.8f", total)
	}
	return uint64(answer), nil
}

func gcdUint(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}
func lcmUint(a, b uint64) uint64 {
	return a / gcdUint(a, b) * b
}

func (s NumberTheoryService) Carmichael(n uint64) (uint64, error) {
	if n == 0 {
		return 0, errors.New("n должно быть >= 1")
	}
	result := uint64(1)
	for _, f := range s.Factorize(n) {
		p, k := f.Prime, f.Power
		var part uint64
		if p == 2 {
			if k == 1 {
				part = 1
			} else if k == 2 {
				part = 2
			} else {
				part = uint64(1) << (k - 2)
			}
		} else {
			part = p - 1
			for i := uint64(1); i < k; i++ {
				part *= p
			}
		}
		result = lcmUint(result, part)
	}
	return result, nil
}
