package main

import (
	"bufio"
	crand "crypto/rand"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
)

const dhPrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"

func dhParameters() (*big.Int, *big.Int, *big.Int, error) {
	p, ok := new(big.Int).SetString(dhPrimeHex, 16)
	if !ok {
		return nil, nil, nil, fmt.Errorf("ошибка параметров Диффи–Хеллмана")
	}
	q := new(big.Int).Sub(p, big.NewInt(1))
	q.Rsh(q, 1)
	g := big.NewInt(2)
	return p, q, g, nil
}

func generatePrivateExponent(q *big.Int) (*big.Int, error) {
	limit := new(big.Int).Sub(q, big.NewInt(3))
	r, err := crand.Int(crand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return r.Add(r, big.NewInt(2)), nil
}

func validateDHPublic(publicKey, p, q *big.Int) error {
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

func parseCipherSettings(args []string) (string, int, string, error) {
	if len(args) == 0 {
		return "", 0, "", fmt.Errorf("укажите DES или Rijndael")
	}
	cipherName := strings.ToUpper(args[0])
	keyLength := 0
	switch cipherName {
	case "DES":
		keyLength = 8
	case "RIJNDAEL", "AES":
		if len(args) < 2 {
			return "", 0, "", fmt.Errorf("для Rijndael укажите длину ключа 128, 192 или 256")
		}
		bits, err := strconv.Atoi(args[1])
		if err != nil || (bits != 128 && bits != 192 && bits != 256) {
			return "", 0, "", fmt.Errorf("длина ключа Rijndael должна быть 128, 192 или 256 бит")
		}
		keyLength = bits / 8
	default:
		return "", 0, "", fmt.Errorf("поддерживаются только DES и Rijndael")
	}
	address := "127.0.0.1:9000"
	if cipherName == "DES" && len(args) > 1 {
		address = args[1]
	}
	if cipherName != "DES" && len(args) > 2 {
		address = args[2]
	}
	return cipherName, keyLength, address, nil
}

func runDHServer(args []string) error {
	cipherName, keyLength, address, err := parseCipherSettings(args)
	if err != nil {
		return err
	}
	p, q, g, err := dhParameters()
	if err != nil {
		return err
	}
	privateKey, err := generatePrivateExponent(q)
	if err != nil {
		return err
	}
	publicKey := new(big.Int).Exp(g, privateKey, p)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Printf("Ожидание второго процесса: %s\n", address)
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	if _, err = fmt.Fprintln(conn, publicKey.Text(16)); err != nil {
		return err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	peerPublic, ok := new(big.Int).SetString(strings.TrimSpace(line), 16)
	if !ok {
		return fmt.Errorf("получено некорректное открытое значение")
	}
	if err = validateDHPublic(peerPublic, p, q); err != nil {
		return err
	}
	shared := new(big.Int).Exp(peerPublic, privateKey, p)
	key := deriveSymmetricKey(shared, p, keyLength)
	fmt.Printf("Роль: сервер\n")
	fmt.Printf("Алгоритм: %s\n", cipherName)
	fmt.Printf("Открытый ключ A: %s\n", publicKey.Text(16))
	fmt.Printf("Открытый ключ B: %s\n", peerPublic.Text(16))
	fmt.Printf("Общий симметричный ключ: %X\n", key)
	return nil
}

func runDHClient(args []string) error {
	cipherName, keyLength, address, err := parseCipherSettings(args)
	if err != nil {
		return err
	}
	p, q, g, err := dhParameters()
	if err != nil {
		return err
	}
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	peerPublic, ok := new(big.Int).SetString(strings.TrimSpace(line), 16)
	if !ok {
		return fmt.Errorf("получено некорректное открытое значение")
	}
	if err = validateDHPublic(peerPublic, p, q); err != nil {
		return err
	}
	privateKey, err := generatePrivateExponent(q)
	if err != nil {
		return err
	}
	publicKey := new(big.Int).Exp(g, privateKey, p)
	if _, err = fmt.Fprintln(conn, publicKey.Text(16)); err != nil {
		return err
	}
	shared := new(big.Int).Exp(peerPublic, privateKey, p)
	key := deriveSymmetricKey(shared, p, keyLength)
	fmt.Printf("Роль: клиент\n")
	fmt.Printf("Алгоритм: %s\n", cipherName)
	fmt.Printf("Открытый ключ A: %s\n", peerPublic.Text(16))
	fmt.Printf("Открытый ключ B: %s\n", publicKey.Text(16))
	fmt.Printf("Общий симметричный ключ: %X\n", key)
	return nil
}
