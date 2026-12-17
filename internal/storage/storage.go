package storage

import (
	"Cryptography/internal/protocol"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"sync"
)

type Store struct {
	root *os.Root
	mu   sync.RWMutex
}

func New(root *os.Root) (*Store, error) {
	if err := root.MkdirAll("files", 0700); err != nil {
		return nil, err
	}
	return &Store{root: root}, nil
}

func validID(id string) bool {
	if len(id) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(decoded) == id
}

func (s *Store) Add(user, name string, data []byte) (protocol.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	parent := path.Join("files", user)
	if err := s.root.MkdirAll(parent, 0700); err != nil {
		return protocol.File{}, err
	}
	id := protocol.RandomID()
	temp := path.Join(parent, ".new-"+id)
	if err := s.root.Mkdir(temp, 0700); err != nil {
		return protocol.File{}, err
	}
	defer s.root.RemoveAll(temp)
	if err := s.root.WriteFile(path.Join(temp, "data.enc"), data, 0600); err != nil {
		return protocol.File{}, err
	}
	if err := s.root.WriteFile(path.Join(temp, "name"), []byte(name), 0600); err != nil {
		return protocol.File{}, err
	}
	folder := path.Join(parent, id)
	if err := s.root.Rename(temp, folder); err != nil {
		return protocol.File{}, err
	}
	return protocol.File{ID: id, Name: name, Path: "/" + path.Join(folder, "data.enc"), Size: int64(len(data))}, nil
}

func (s *Store) List(user string) ([]protocol.File, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	files := make([]protocol.File, 0)
	parent := path.Join("files", user)
	dir, err := s.root.Open(parent)
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !validID(id) {
			continue
		}
		folder := path.Join(parent, id)
		name, err := s.root.ReadFile(path.Join(folder, "name"))
		if err != nil {
			return nil, err
		}
		filename := path.Join(folder, "data.enc")
		info, err := s.root.Stat(filename)
		if err != nil {
			return nil, err
		}
		files = append(files, protocol.File{ID: id, Name: string(name), Path: "/" + filename, Size: info.Size()})
	}
	return files, nil
}

func (s *Store) Open(user, id string) (*os.File, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.root.Open(path.Join("files", user, id, "data.enc"))
}

func (s *Store) Delete(user, id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	parent := path.Join("files", user)
	temp := path.Join(parent, ".deleted-"+protocol.RandomID())
	if err := s.root.Rename(path.Join(parent, id), temp); err != nil {
		return err
	}
	return s.root.RemoveAll(temp)
}
