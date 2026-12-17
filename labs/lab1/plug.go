package main


type PlugCipher struct{}

func (p *PlugCipher) SetKey(key []byte) {

}

func (p *PlugCipher) Encrypt(block []byte) []byte {
	return block
}

func (p *PlugCipher) Decrypt(block []byte) []byte {
	return block
}