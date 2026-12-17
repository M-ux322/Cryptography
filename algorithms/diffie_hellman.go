package algorithms

import (
	crand "crypto/rand"
	"fmt"
	"math/big"
)

const dhPrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"

func DHParameters() (*big.Int, *big.Int, *big.Int, error) {
	p, ok := new(big.Int).SetString(dhPrimeHex, 16)
	if !ok {
		return nil, nil, nil, fmt.Errorf("ошибка параметров Диффи–Хеллмана")
	}
	q := new(big.Int).Sub(p, big.NewInt(1))
	q.Rsh(q, 1)
	g := big.NewInt(2)
	return p, q, g, nil
}

func GeneratePrivateExponent(q *big.Int) (*big.Int, error) {
	limit := new(big.Int).Sub(q, big.NewInt(3))
	r, err := crand.Int(crand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return r.Add(r, big.NewInt(2)), nil
}

func ValidateDHPublic(publicKey, p, q *big.Int) error {
	min := big.NewInt(2)
	max := new(big.Int).Sub(p, big.NewInt(2))
	if publicKey.Cmp(min) < 0 || publicKey.Cmp(max) > 0 {
		return fmt.Errorf("недопустимое открытое значение")
	}
	check := new(big.Int).Exp(publicKey, q, p)
	if check.Cmp(big.NewInt(1)) != 0 {
		return fmt.Errorf("открытое значение не принадлежит используемой подгруппе")
	}
	return nil
}

func deriveSymmetricKey(shared, p *big.Int, keyLength int) []byte {
	width := (p.BitLen() + 7) / 8
	secret := make([]byte, width)
	shared.FillBytes(secret)
	key := make([]byte, keyLength)
	copy(key, secret[len(secret)-keyLength:])
	return key
}
