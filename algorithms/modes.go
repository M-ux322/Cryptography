package algorithms

import (
	"math/big"
	"runtime"
	"sync"
)

func parallelBlocks(count int, work func(int)) {
	workers := runtime.GOMAXPROCS(0)
	if workers > count {
		workers = count
	}
	if workers <= 1 {
		for i := 0; i < count; i++ {
			work(i)
		}
		return
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			for i := start; i < count; i += workers {
				work(i)
			}
		}(w)
	}
	wg.Wait()
}

func (ctx *CipherContext) encryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := start + bs
		block := data[start:end]
		encrypted := ctx.cipher.Encrypt(block)
		copy(res[start:end], encrypted)
	})
	return res, nil
}

func xorBlocks(a, b []byte) []byte {
	res := make([]byte, len(a))
	for i := 0; i < len(a); i++ {
		res[i] = a[i] ^ b[i]
	}
	return res
}

func (ctx *CipherContext) encryptCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		xored := xorBlocks(prev, block)
		encrypted := ctx.cipher.Encrypt(xored)
		res = append(res, encrypted...)
		prev = encrypted
	}
	return res, nil
}

func (ctx *CipherContext) encryptPCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		xored := xorBlocks(prev, block)
		encrypted := ctx.cipher.Encrypt(xored)
		res = append(res, encrypted...)
		prev = xorBlocks(encrypted, block)
	}
	return res, nil
}

func (ctx *CipherContext) encryptCFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		encrypted := xorBlocks(block, gamma)
		res = append(res, encrypted...)
		prev = encrypted
	}
	return res, nil
}

func (ctx *CipherContext) encryptOFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		encrypted := xorBlocks(block, gamma)
		res = append(res, encrypted...)
		prev = gamma
	}
	return res, nil
}

func (ctx *CipherContext) counterBlock(index int, delta uint64) []byte {
	counter := new(big.Int).SetBytes(ctx.iv)
	step := new(big.Int).SetUint64(delta)
	step.Mul(step, new(big.Int).SetUint64(uint64(index)))
	counter.Add(counter, step)
	raw := counter.Bytes()
	if len(raw) > ctx.blockSize {
		raw = raw[len(raw)-ctx.blockSize:]
	}
	out := make([]byte, ctx.blockSize)
	copy(out[len(out)-len(raw):], raw)
	return out
}
func (ctx *CipherContext) encryptCounter(data []byte, delta uint64) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, len(data))
	parallelBlocks(len(data)/bs, func(index int) {
		start := index * bs
		gamma := ctx.cipher.Encrypt(ctx.counterBlock(index, delta))
		copy(res[start:start+bs], xorBlocks(data[start:start+bs], gamma))
	})
	return res, nil
}
func (ctx *CipherContext) encryptCTR(data []byte) ([]byte, error) { return ctx.encryptCounter(data, 1) }

func (ctx *CipherContext) encryptRandomDelta(data []byte) ([]byte, error) {
	return ctx.encryptCounter(data, ctx.delta)
}

func (ctx *CipherContext) decryptECB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := start + bs
		block := data[start:end]
		decrypted := ctx.cipher.Decrypt(block)
		copy(res[start:end], decrypted)
	})
	return res, nil
}

func (ctx *CipherContext) decryptCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := start + bs
		block := data[start:end]
		decrypted := ctx.cipher.Decrypt(block)

		var prev []byte
		if index == 0 {
			prev = ctx.iv
		} else {
			prev = data[(index-1)*bs : index*bs]
		}
		xored := xorBlocks(prev, decrypted)
		copy(res[start:end], xored)
	})
	return res, nil
}

func (ctx *CipherContext) decryptPCBC(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	res := make([]byte, 0, len(data))
	prev := ctx.iv

	for i := 0; i < len(data); i += bs {
		encrypted := data[i : i+bs]
		decrypted := ctx.cipher.Decrypt(encrypted)
		block := xorBlocks(prev, decrypted)
		res = append(res, block...)
		prev = xorBlocks(encrypted, block)
	}
	return res, nil
}

func (ctx *CipherContext) decryptCFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	countBlock := len(data) / bs
	res := make([]byte, len(data))

	parallelBlocks(countBlock, func(index int) {
		start := index * bs
		end := (index + 1) * bs
		encrypted := data[start:end]

		var prev []byte
		if index == 0 {
			prev = ctx.iv
		} else {
			prev = data[(index-1)*bs : index*bs]
		}

		gamma := ctx.cipher.Encrypt(prev)
		block := xorBlocks(encrypted, gamma)
		copy(res[start:end], block)
	})
	return res, nil
}

func (ctx *CipherContext) decryptOFB(data []byte) ([]byte, error) {
	bs := ctx.blockSize
	prev := ctx.iv
	res := make([]byte, 0, len(data))

	for i := 0; i < len(data); i += bs {
		block := data[i : i+bs]
		gamma := ctx.cipher.Encrypt(prev)
		decrypted := xorBlocks(block, gamma)
		res = append(res, decrypted...)
		prev = gamma
	}
	return res, nil
}

func (ctx *CipherContext) decryptCTR(data []byte) ([]byte, error) {
	return ctx.encryptCTR(data)
}

func (ctx *CipherContext) decryptRandomDelta(data []byte) ([]byte, error) {
	return ctx.encryptRandomDelta(data)
}
