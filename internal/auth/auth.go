package auth

import (
	"Cryptography/internal/protocol"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
)

var ErrDuplicate = errors.New("логин уже зарегистрирован")
var ErrCredentials = errors.New("неверный логин или пароль")
var ErrInput = errors.New("логин: 1–64 буквы, цифры или ._-; пароль: 8–256 байт")

type account struct {
	Salt []byte
	Hash []byte
}

type session struct {
	user    string
	expires time.Time
}

type Service struct {
	root     *os.Root
	mu       sync.Mutex
	sessions map[string]session
}

func New(root *os.Root) (*Service, error) {
	if err := root.MkdirAll("users", 0700); err != nil {
		return nil, err
	}
	return &Service{root: root, sessions: make(map[string]session)}, nil
}

func userID(login string) string {
	hash := sha256.Sum256([]byte(login))
	return hex.EncodeToString(hash[:])
}

func valid(c protocol.Credentials) bool {
	if c.Login == "" || len(c.Login) > 64 || len(c.Password) < 8 || len(c.Password) > 256 {
		return false
	}
	for _, r := range c.Login {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r) {
			return false
		}
	}
	return true
}

func passwordHash(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, 600000, 32)
}

func (s *Service) Register(c protocol.Credentials) error {
	if !valid(c) {
		return ErrInput
	}
	var salt [16]byte
	rand.Read(salt[:])
	hash, err := passwordHash(c.Password, salt[:])
	if err != nil {
		return err
	}
	record, err := json.Marshal(account{Salt: salt[:], Hash: hash})
	if err != nil {
		return err
	}
	name := path.Join("users", userID(c.Login)+".json")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err = s.root.Stat(name); err == nil {
		return ErrDuplicate
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp := path.Join("users", ".new-"+protocol.RandomID())
	if err = s.root.WriteFile(temp, record, 0600); err != nil {
		_ = s.root.Remove(temp)
		return err
	}
	if err = s.root.Rename(temp, name); err != nil {
		_ = s.root.Remove(temp)
		return err
	}
	return nil
}

func (s *Service) Login(c protocol.Credentials) (string, error) {
	if !valid(c) {
		return "", ErrCredentials
	}
	id := userID(c.Login)
	data, err := s.root.ReadFile(path.Join("users", id+".json"))
	record := account{Salt: make([]byte, 16), Hash: make([]byte, 32)}
	if err == nil {
		if err = json.Unmarshal(data, &record); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	hash, err := passwordHash(c.Password, record.Salt)
	if err != nil {
		return "", err
	}
	if data == nil || subtle.ConstantTimeCompare(hash, record.Hash) != 1 {
		return "", ErrCredentials
	}
	token := protocol.RandomID()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for old, value := range s.sessions {
		if !now.Before(value.expires) {
			delete(s.sessions, old)
		}
	}
	s.sessions[token] = session{user: id, expires: now.Add(24 * time.Hour)}
	return token, nil
}

func (s *Service) User(token string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[token]
	if ok && !time.Now().Before(entry.expires) {
		delete(s.sessions, token)
		ok = false
	}
	return entry.user, ok
}
