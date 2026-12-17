package protocol

import (
	"crypto/rand"
	"encoding/hex"
)

const MaxFileSize = 32 << 20

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token string `json:"token"`
}

type File struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type Error struct {
	Message string `json:"error"`
}

func RandomID() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
