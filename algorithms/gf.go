package algorithms

import (
	"fmt"
	"math/big"
	"math/bits"
	"sort"
)

type GFService struct{}

func (GFService) Add(a, b byte) byte { return a ^ b }

func multiplyRaw(a, b, modulus byte) byte {
	var result byte
	for b != 0 {
		if b&1 != 0 {
			result ^= a
		}
		carry := a & 0x80
		a <<= 1
		if carry != 0 {
			a ^= modulus
		}
		b >>= 1
	}
	return result
}

func (g GFService) Multiply(a, b, modulus byte) (byte, error) {
	if !g.IsIrreducible(modulus) {
		return 0, fmt.Errorf("приводимый модуль 0x%03X", 0x100|uint16(modulus))
	}
	return multiplyRaw(a, b, modulus), nil
}

func (g GFService) Inverse(a, modulus byte) (byte, error) {
	if !g.IsIrreducible(modulus) {
		return 0, fmt.Errorf("приводимый модуль 0x%03X", 0x100|uint16(modulus))
	}
	if a == 0 {
		return 0, fmt.Errorf("нулевой элемент не имеет обратного")
	}
	result := byte(1)
	for exponent := 254; exponent != 0; exponent >>= 1 {
		if exponent&1 != 0 {
			result = multiplyRaw(result, a, modulus)
		}
		a = multiplyRaw(a, a, modulus)
	}
	return result, nil
}

func remainderSmall(a, b uint16) uint16 {
	db := bits.Len16(b)
	for a != 0 && bits.Len16(a) >= db {
		a ^= b << (bits.Len16(a) - db)
	}
	return a
}

func (GFService) IsIrreducible(modulus byte) bool {
	f := uint16(0x100) | uint16(modulus)

	for degree := 1; degree <= 4; degree++ {
		for d := uint16(1) << degree; d < uint16(1)<<(degree+1); d++ {
			if remainderSmall(f, d) == 0 {
				return false
			}
		}
	}
	return true
}

func (g GFService) IrreduciblePolynomials() []byte {
	result := make([]byte, 0, 30)
	for m := 0; m < 256; m++ {
		if g.IsIrreducible(byte(m)) {
			result = append(result, byte(m))
		}
	}
	return result
}

func polyDivMod(a, b *big.Int) (*big.Int, *big.Int) {
	if b.Sign() == 0 {
		panic("деление полинома на ноль")
	}
	q, r := new(big.Int), new(big.Int).Set(a)
	for r.Sign() != 0 && r.BitLen() >= b.BitLen() {
		shift := r.BitLen() - b.BitLen()
		q.SetBit(q, shift, 1)
		r.Xor(r, new(big.Int).Lsh(b, uint(shift)))
	}
	return q, r
}

func polyGCD(a, b *big.Int) *big.Int {
	a, b = new(big.Int).Set(a), new(big.Int).Set(b)
	for b.Sign() != 0 {
		_, r := polyDivMod(a, b)
		a, b = b, r
	}
	return a
}

func polyMultiply(a, b *big.Int) *big.Int {
	result := new(big.Int)
	for i := 0; i < b.BitLen(); i++ {
		if b.Bit(i) != 0 {
			result.Xor(result, new(big.Int).Lsh(a, uint(i)))
		}
	}
	return result
}

func polyDerivative(f *big.Int) *big.Int {
	d := new(big.Int)
	for i := 1; i < f.BitLen(); i += 2 {
		if f.Bit(i) != 0 {
			d.SetBit(d, i-1, 1)
		}
	}
	return d
}

func polySqrt(f *big.Int) *big.Int {
	r := new(big.Int)
	for i := 0; i < f.BitLen(); i += 2 {
		if f.Bit(i) != 0 {
			r.SetBit(r, i/2, 1)
		}
	}
	return r
}

func berlekampBasis(f *big.Int) []*big.Int {
	n := f.BitLen() - 1
	rows := make([]*big.Int, n)
	for i := range rows {
		rows[i] = new(big.Int)
		rows[i].SetBit(rows[i], i, 1)
	}
	for j := 0; j < n; j++ {
		_, r := polyDivMod(new(big.Int).SetBit(new(big.Int), 2*j, 1), f)
		for i := 0; i < r.BitLen(); i++ {
			if r.Bit(i) != 0 {
				rows[i].SetBit(rows[i], j, rows[i].Bit(j)^1)
			}
		}
	}
	pivots := make([]int, 0, n)
	used := make([]bool, n)
	rank := 0
	for col := 0; col < n; col++ {
		p := rank
		for p < n && rows[p].Bit(col) == 0 {
			p++
		}
		if p == n {
			continue
		}
		rows[p], rows[rank] = rows[rank], rows[p]
		for i := 0; i < n; i++ {
			if i != rank && rows[i].Bit(col) != 0 {
				rows[i].Xor(rows[i], rows[rank])
			}
		}
		pivots = append(pivots, col)
		used[col] = true
		rank++
	}
	var basis []*big.Int
	for free := 0; free < n; free++ {
		if used[free] {
			continue
		}
		v := new(big.Int).SetBit(new(big.Int), free, 1)
		for i, col := range pivots {
			if rows[i].Bit(free) != 0 {
				v.SetBit(v, col, 1)
			}
		}
		basis = append(basis, v)
	}
	return basis
}

func factorRecursive(f *big.Int, factors *[]*big.Int) {
	degree := f.BitLen() - 1
	if degree <= 0 {
		return
	}
	if degree == 1 {
		*factors = append(*factors, new(big.Int).Set(f))
		return
	}
	d := polyDerivative(f)
	if d.Sign() == 0 {
		var half []*big.Int
		factorRecursive(polySqrt(f), &half)
		for _, h := range half {
			*factors = append(*factors, new(big.Int).Set(h), new(big.Int).Set(h))
		}
		return
	}
	common := polyGCD(f, d)
	if common.BitLen() > 1 {
		q, _ := polyDivMod(f, common)
		factorRecursive(common, factors)
		factorRecursive(q, factors)
		return
	}

	for _, v := range berlekampBasis(f) {
		if v.BitLen() <= 1 {
			continue
		}
		g := polyGCD(f, v)
		if g.BitLen() > 1 && g.BitLen() < f.BitLen() {
			q, _ := polyDivMod(f, g)
			factorRecursive(g, factors)
			factorRecursive(q, factors)
			return
		}
	}
	*factors = append(*factors, new(big.Int).Set(f))
}

func (GFService) Factor(f *big.Int) ([]*big.Int, error) {
	if f == nil || f.Sign() <= 0 {
		return nil, fmt.Errorf("нужен ненулевой двоичный полином")
	}
	factors := make([]*big.Int, 0)
	factorRecursive(f, &factors)
	sort.Slice(factors, func(i, j int) bool { return factors[i].Cmp(factors[j]) < 0 })
	return factors, nil
}

func polynomialString(f *big.Int) string {
	result := ""
	for i := f.BitLen() - 1; i >= 0; i-- {
		if f.Bit(i) == 0 {
			continue
		}
		if result != "" {
			result += " + "
		}
		switch i {
		case 0:
			result += "1"
		case 1:
			result += "x"
		default:
			result += fmt.Sprintf("x^%d", i)
		}
	}
	if result == "" {
		return "0"
	}
	return result
}
