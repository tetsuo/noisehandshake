package noise

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// MaxMessageLength is the maximum Noise message size in bytes, including keys and authentication tags.
	MaxMessageLength = 65535
	// KeyBytes is the ChaCha20-Poly1305 key size in bytes.
	KeyBytes = 32
	// MacBytes is the Poly1305 authentication tag size in bytes.
	MacBytes = 16
)

var (
	// ErrCiphertextTooLong indicates that a message exceeds MaxMessageLength.
	ErrCiphertextTooLong = errors.New("ciphertext exceeds maximum message length")
	// ErrInvalidKeySize indicates that a cipher key is not KeyBytes long.
	ErrInvalidKeySize = errors.New("invalid key size for ChaCha20Poly1305")
	// ErrNonceExhausted prevents use of Noise's reserved nonce and nonce wraparound.
	ErrNonceExhausted = errors.New("noise: nonce exhausted")
	// ErrCipherCleared indicates a destroyed cipher state. It cannot be reused.
	ErrCipherCleared = errors.New("noise: cipher state cleared")
)

// CipherState holds a cipher key and message counter for one direction.
// Do not copy it or use it concurrently.
// The zero value passes plaintext through for unkeyed handshake messages.
// Use only cipher states from a completed, authorized handshake for transport.
type CipherState struct {
	key      []byte
	aead     cipher.AEAD
	nonce    uint64
	nonceBuf [chacha20poly1305.NonceSize]byte
	cleared  bool
}

func newCipherState(key []byte) (*CipherState, error) {
	cs := &CipherState{
		nonce: 0,
	}
	if key != nil {
		if len(key) != KeyBytes {
			return nil, ErrInvalidKeySize
		}
		cs.initializeKey(key)
	}
	return cs, nil
}

// The caller must supply a key of exactly KeyBytes bytes.
func (cs *CipherState) initializeKey(key []byte) {
	if cs.key == nil {
		cs.key = make([]byte, KeyBytes)
	}
	copy(cs.key, key)
	cs.cleared = false

	var err error
	cs.aead, err = chacha20poly1305.New(cs.key)
	if err != nil {
		panic(fmt.Sprintf("cipher: failed to initialize AEAD: %v", err))
	}

	cs.nonce = 0
}

// HasKey reports whether encryption is enabled. It returns false after Clear.
func (cs *CipherState) HasKey() bool {
	return cs.aead != nil
}

// Encrypt appends plaintext encrypted with associated data ad to dst and advances the message counter.
// With no key, it appends plaintext unchanged. The message, including its tag, must fit within MaxMessageLength.
//
// For in-place encryption, use plaintext[:0] as dst. Otherwise, the output must not overlap plaintext;
// it must never overlap ad.
func (cs *CipherState) Encrypt(dst, plaintext, ad []byte) ([]byte, error) {
	if cs.cleared {
		return nil, ErrCipherCleared
	}
	limit := MaxMessageLength
	if cs.HasKey() {
		limit -= MacBytes
	}
	// Reject before Seal so an error cannot expose ciphertext under a nonce that a later call could reuse.
	if len(plaintext) > limit {
		return nil, ErrCiphertextTooLong
	}
	if !cs.HasKey() {
		return append(dst, plaintext...), nil
	}
	if cs.nonce == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}

	binary.LittleEndian.PutUint64(cs.nonceBuf[4:], cs.nonce)
	ret := cs.aead.Seal(dst, cs.nonceBuf[:], plaintext, ad)
	cs.nonce++
	return ret, nil
}

// Decrypt authenticates ciphertext with associated data ad, appends the plaintext to dst,
// and advances the message counter. With no key, it appends ciphertext unchanged.
// An error leaves the counter unchanged but may overwrite dst's backing array.
//
// For in-place decryption, use ciphertext[:0] as dst. Otherwise, the output must not overlap ciphertext;
// it must never overlap ad.
func (cs *CipherState) Decrypt(dst, ciphertext, ad []byte) ([]byte, error) {
	if cs.cleared {
		return nil, ErrCipherCleared
	}
	if len(ciphertext) > MaxMessageLength {
		return nil, ErrCiphertextTooLong
	}
	if !cs.HasKey() {
		return append(dst, ciphertext...), nil
	}
	if cs.nonce == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}

	binary.LittleEndian.PutUint64(cs.nonceBuf[4:], cs.nonce)

	ret, err := cs.aead.Open(dst, cs.nonceBuf[:], ciphertext, ad)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	cs.nonce++
	return ret, nil
}

// Clear permanently disables Encrypt and Decrypt and discards the key.
// Memory erasure is best effort; Go and the cipher implementation may retain internal key material.
func (cs *CipherState) Clear() {
	if cs.key != nil {
		for i := range cs.key {
			cs.key[i] = 0
		}
		cs.key = nil
	}
	cs.aead = nil
	cs.nonce = 0
	clear(cs.nonceBuf[:])
	cs.cleared = true
}

// Key returns a separate slice containing the cipher key, or nil if no key is set.
// The caller is responsible for protecting and clearing the returned key.
func (cs *CipherState) Key() []byte {
	if cs.key == nil {
		return nil
	}
	key := make([]byte, len(cs.key))
	copy(key, cs.key)
	return key
}
