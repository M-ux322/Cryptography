package algorithms

type KeyExpander interface {
	Expand(key []byte) [][]byte
}

type RoundFunction interface {
	Apply(block []byte, roundKey []byte) []byte
}

type Cipher interface {
	SetKey(key []byte)
	Encrypt(block []byte) []byte
	Decrypt(block []byte) []byte
}
