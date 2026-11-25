package noise

import (
	"crypto/hmac"
	"fmt"
	"hash"

	"golang.org/x/crypto/blake2b"
)

const (
	hashLen = 64
)

func newBLAKE2b512() hash.Hash {
	h, err := blake2b.New512(nil)
	if err != nil {
		panic(fmt.Sprintf("noise: could not create BLAKE2b-512 hash: %v", err))
	}
	return h
}

// hkdf returns numChunks outputs of hashLen bytes. Noise uses two or three outputs with nil info.
func hkdf(salt, inputKeyMaterial, info []byte, numChunks int) [][]byte {
	extractMac := hmac.New(newBLAKE2b512, salt)
	extractMac.Write(inputKeyMaterial)
	prk := extractMac.Sum(nil)
	defer clear(prk)

	results := make([][]byte, numChunks)
	var lastChunk []byte

	expandMac := hmac.New(newBLAKE2b512, prk)
	for i := range numChunks {
		expandMac.Reset()

		if lastChunk != nil {
			expandMac.Write(lastChunk)
		}
		expandMac.Write(info)
		expandMac.Write([]byte{byte(i + 1)})

		lastChunk = expandMac.Sum(nil)
		results[i] = lastChunk
	}

	return results
}

func clearOutputs(outputs [][]byte) {
	for _, output := range outputs {
		clear(output)
	}
}
