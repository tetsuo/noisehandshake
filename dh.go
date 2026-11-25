package noise

import (
	"crypto/rand"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
)

const (
	// DiffieHellmanLength is the X25519 shared secret size in bytes.
	DiffieHellmanLength = 32
	// PublicKeyLength is the X25519 public key size in bytes.
	PublicKeyLength = 32
	// SecretKeyLength is the X25519 private key size in bytes.
	SecretKeyLength = 32
	// DiffieHellmanAlgorithm is the Noise name for X25519.
	DiffieHellmanAlgorithm = "25519"
)

// KeyPair holds an X25519 public key and its private key, each 32 bytes long.
type KeyPair struct {
	PublicKey []byte
	SecretKey []byte
}

// Curve implements X25519 key agreement. Its zero value is ready for use.
type Curve struct{}

// DefaultCurve is the X25519 implementation used when Config.Curve is nil.
var DefaultCurve = &Curve{}

// GenerateKeyPair generates an X25519 key pair using crypto/rand when privKey is nil.
// Otherwise, privKey must contain a 32-byte private key.
// The returned key pair owns separate storage and does not modify privKey.
func (c *Curve) GenerateKeyPair(privKey []byte) (*KeyPair, error) {
	secretKey := make([]byte, SecretKeyLength)

	if privKey != nil {
		if len(privKey) != SecretKeyLength {
			return nil, fmt.Errorf("noise: invalid private key length %d, expected %d", len(privKey), SecretKeyLength)
		}
		copy(secretKey, privKey)
	} else {
		if _, err := io.ReadFull(rand.Reader, secretKey); err != nil {
			clear(secretKey)
			return nil, fmt.Errorf("noise: failed to generate random key: %w", err)
		}
	}

	publicKey, err := curve25519.X25519(secretKey, curve25519.Basepoint)
	if err != nil {
		clear(secretKey)
		return nil, fmt.Errorf("noise: X25519 operation failed: %w", err)
	}

	return &KeyPair{
		PublicKey: publicKey,
		SecretKey: secretKey,
	}, nil
}

// DH returns the X25519 shared secret for a remote public key and a local private key.
// It rejects invalid key lengths and low-order public keys.
// The caller owns the returned secret.
func (c *Curve) DH(publicKey []byte, localKey *KeyPair) ([]byte, error) {
	if len(publicKey) != PublicKeyLength {
		return nil, fmt.Errorf("noise: invalid public key length %d, expected %d", len(publicKey), PublicKeyLength)
	}
	if localKey == nil {
		return nil, fmt.Errorf("noise: missing local key pair")
	}
	if len(localKey.SecretKey) != SecretKeyLength {
		return nil, fmt.Errorf("noise: invalid secret key length %d, expected %d", len(localKey.SecretKey), SecretKeyLength)
	}

	sharedSecret, err := curve25519.X25519(localKey.SecretKey, publicKey)
	if err != nil {
		return nil, fmt.Errorf("noise: DH calculation failed: %w", err)
	}

	return sharedSecret, nil
}

// ALG returns the Noise algorithm name, "25519".
func (c *Curve) ALG() string {
	return DiffieHellmanAlgorithm
}
