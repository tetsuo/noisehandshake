// Package noise implements Noise handshakes with X25519, ChaCha20-Poly1305, and BLAKE2b-512.
// Client and Server authenticate peers and return encrypted connections.
// NoiseState provides message-oriented handshakes for protocols with their own framing and peer verification.
package noise

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
)

// Token identifies a Noise handshake operation.
// In DH tokens, the first key belongs to the initiator and the second to the responder;
// E is ephemeral and S is static.
type Token int

const (
	TokenPreshareIS Token = iota - 2 // initiator's static pre-message key
	TokenPreshareRS                  // responder's static pre-message key
	TokenPSK
	TokenE
	TokenS
	TokenEE
	TokenES
	TokenSE
	TokenSS
)

// HandshakePattern defines a supported Noise handshake pattern.
// NewNoiseState accepts only the exported standard patterns with their original tokens.
// Treat these patterns as read-only.
type HandshakePattern struct {
	Name     string
	Messages [][]Token
	Preshare []Token
}

var (
	// PatternNN provides no peer authentication.
	PatternNN = standardPattern("NN")
	// PatternNNpsk0 authenticates possession of a pre-shared key.
	PatternNNpsk0 = standardPattern("NNpsk0")
	// PatternXX exchanges static keys that the application must verify against trusted identities.
	PatternXX = standardPattern("XX")
	// PatternXXpsk0 combines static key exchange with a pre-shared key.
	PatternXXpsk0 = standardPattern("XXpsk0")
	// PatternIK requires the initiator to know the responder's static key.
	PatternIK = standardPattern("IK")
	// PatternXK requires the responder's static key before the handshake and sends the initiator's
	// identity in the third message.
	PatternXK = standardPattern("XK")
)

// Validation must not depend on the mutable exported pattern values.
func standardPattern(name string) *HandshakePattern {
	p := &HandshakePattern{Name: name}
	switch name {
	case "NN", "NNpsk0":
		p.Messages = [][]Token{{TokenE}, {TokenE, TokenEE}}
	case "XX", "XXpsk0":
		p.Messages = [][]Token{{TokenE}, {TokenE, TokenEE, TokenS, TokenES}, {TokenS, TokenSE}}
	case "IK":
		p.Preshare = []Token{TokenPreshareRS}
		p.Messages = [][]Token{{TokenE, TokenES, TokenS, TokenSS}, {TokenE, TokenEE, TokenSE}}
	case "XK":
		p.Preshare = []Token{TokenPreshareRS}
		p.Messages = [][]Token{{TokenE, TokenES}, {TokenE, TokenEE}, {TokenS, TokenSE}}
	default:
		return nil
	}
	if name == "NNpsk0" || name == "XXpsk0" {
		p.Messages[0] = append([]Token{TokenPSK}, p.Messages[0]...)
	}
	return p
}

var (
	// ErrInvalidPattern indicates an unsupported pattern or modified standard tokens.
	ErrInvalidPattern = errors.New("noise: unsupported or modified handshake pattern")
	// ErrHandshakeState indicates an invalid lifecycle call or message direction.
	ErrHandshakeState = errors.New("noise: invalid handshake state or message direction")
	// ErrHandshakeFailed indicates a failed or destroyed handshake that cannot be reused.
	ErrHandshakeFailed = errors.New("noise: handshake failed or destroyed")
)

// NoiseState is a single-use handshake created by NewNoiseState. Do not copy it or use it concurrently.
// Call Initialize once, then alternate Send and Recv, starting with the initiator's Send.
// Message-processing errors destroy the state; invalid lifecycle calls leave it unchanged.
//
// The application must verify the peer's identity before using transport keys.
// Use Client or Server for an authenticated byte stream.
type NoiseState struct {
	*symmetricState
	s, e           *KeyPair
	re, rs         []byte
	psk            []byte
	pattern        *HandshakePattern
	messageIndex   int
	initiator      bool
	isPskHandshake bool
	initialized    bool
	complete       bool
	failed         bool
	tx, rx         *CipherState
	hash           []byte
}

// Config configures a NoiseState. The state owns separate key storage and does not modify the configuration.
// Do not mutate the configuration or its slices during construction.
type Config struct {
	// Curve defaults to DefaultCurve when nil.
	Curve *Curve
	// StaticKeypair must have matching public and private keys. If nil, a key pair
	// is generated when the pattern requires one.
	StaticKeypair *KeyPair
	// PSK must be a random 32-byte shared key for a PSK pattern, and nil otherwise.
	PSK []byte
}

// NewNoiseState creates an uninitialized handshake for the selected role and standard pattern.
// A nil config uses default settings. Call Initialize before sending or receiving messages.
func NewNoiseState(pattern *HandshakePattern, initiator bool, config *Config) (*NoiseState, error) {
	if pattern == nil {
		return nil, ErrInvalidPattern
	}
	p := standardPattern(pattern.Name)
	if p == nil || !slices.Equal(p.Preshare, pattern.Preshare) || len(p.Messages) != len(pattern.Messages) {
		return nil, ErrInvalidPattern
	}
	for i := range p.Messages {
		if !slices.Equal(p.Messages[i], pattern.Messages[i]) {
			return nil, ErrInvalidPattern
		}
	}
	if config == nil {
		config = &Config{}
	}
	isPSK := hasPskToken(p.Messages)
	if isPSK && len(config.PSK) != KeyBytes {
		return nil, errors.New("noise: PSK pattern requires exactly 32 bytes of key material")
	}
	if !isPSK && config.PSK != nil {
		return nil, errors.New("noise: PSK supplied to a non-PSK pattern")
	}
	curve := config.Curve
	if curve == nil {
		curve = DefaultCurve
	}
	var static *KeyPair
	if config.StaticKeypair != nil {
		kp := config.StaticKeypair
		if len(kp.PublicKey) != PublicKeyLength || len(kp.SecretKey) != SecretKeyLength {
			return nil, errors.New("noise: invalid static key pair lengths")
		}
		var err error
		static, err = curve.GenerateKeyPair(kp.SecretKey)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(static.PublicKey, kp.PublicKey) != 1 {
			clear(static.SecretKey)
			return nil, errors.New("noise: static public and private keys do not match")
		}
	} else if p.Name != "NN" && p.Name != "NNpsk0" {
		var err error
		static, err = curve.GenerateKeyPair(nil)
		if err != nil {
			return nil, err
		}
	}
	return &NoiseState{
		symmetricState: newSymmetricState(curve),
		s:              static, psk: bytes.Clone(config.PSK), pattern: p,
		initiator: initiator, isPskHandshake: isPSK,
	}, nil
}

// Initialize binds the handshake to prologue, which must match at both endpoints.
// An IK or XK initiator must set remoteStatic to the trusted responder's 32-byte public key.
// All other roles and patterns require nil.
func (ns *NoiseState) Initialize(prologue, remoteStatic []byte) (err error) {
	if ns.failed {
		return ErrHandshakeFailed
	}
	if ns.initialized || ns.pattern == nil || ns.symmetricState == nil {
		return ErrHandshakeState
	}
	defer func() {
		if err != nil {
			ns.Destroy()
		}
	}()
	needsRemote := ns.initiator && len(ns.pattern.Preshare) != 0
	if needsRemote {
		if len(remoteStatic) != PublicKeyLength {
			return errors.New("noise: a 32-byte remote static key is required")
		}
		ns.rs = bytes.Clone(remoteStatic)
	} else if remoteStatic != nil {
		return errors.New("noise: unexpected remote static pre-message key")
	}
	protocolName := fmt.Sprintf("Noise_%s_%s_ChaChaPoly_BLAKE2b", ns.pattern.Name, ns.curve.ALG())
	ns.initializeSymmetric([]byte(protocolName))
	ns.mixHash(prologue)
	for _, token := range ns.pattern.Preshare {
		remote := (ns.initiator && token == TokenPreshareRS) || (!ns.initiator && token == TokenPreshareIS)
		if remote {
			ns.mixHash(ns.rs)
		} else {
			ns.mixHash(ns.s.PublicKey)
		}
	}
	ns.initialized = true
	return nil
}

func (ns *NoiseState) checkDirection(send bool) error {
	if ns.failed {
		return ErrHandshakeFailed
	}
	if !ns.initialized || ns.complete || ns.pattern == nil || send != ((ns.messageIndex%2 == 0) == ns.initiator) {
		return ErrHandshakeState
	}
	return nil
}

// The size limit includes key tokens and tags, not just the payload.
func (ns *NoiseState) messageSize(payloadLen int) (int, error) {
	overhead := 0
	keyed := ns.cs.HasKey()
	for _, token := range ns.pattern.Messages[ns.messageIndex] {
		switch token {
		case TokenE:
			overhead += PublicKeyLength
			keyed = keyed || ns.isPskHandshake
		case TokenS:
			overhead += PublicKeyLength
			if keyed {
				overhead += MacBytes
			}
		default: // PSK or DH
			keyed = true
		}
	}
	if keyed {
		overhead += MacBytes
	}
	if payloadLen > MaxMessageLength-overhead {
		return 0, ErrCiphertextTooLong
	}
	return payloadLen + overhead, nil
}

// Send constructs the next handshake message with payload.
// Handshake payload protection depends on the pattern and step;
// do not send application secrets in handshake payloads.
func (ns *NoiseState) Send(payload []byte) (message []byte, err error) {
	if err = ns.checkDirection(true); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			ns.Destroy()
		}
	}()
	size, err := ns.messageSize(len(payload))
	if err != nil {
		return nil, err
	}
	message = make([]byte, 0, size)
	for _, token := range ns.pattern.Messages[ns.messageIndex] {
		switch token {
		case TokenPSK:
			ns.mixKeyAndHash(ns.psk)
		case TokenE:
			if ns.e == nil {
				ns.e, err = ns.curve.GenerateKeyPair(nil)
				if err != nil {
					return nil, err
				}
			}
			ns.mixHash(ns.e.PublicKey)
			if ns.isPskHandshake {
				ns.mixKeyNormal(ns.e.PublicKey)
			}
			message = append(message, ns.e.PublicKey...)
		case TokenS:
			start := len(message)
			message, err = ns.cs.Encrypt(message, ns.s.PublicKey, ns.digest)
			if err != nil {
				return nil, err
			}
			ns.mixHash(message[start:])
		default:
			if err = ns.mixDH(token); err != nil {
				return nil, err
			}
		}
	}
	start := len(message)
	message, err = ns.cs.Encrypt(message, payload, ns.digest)
	if err != nil {
		return nil, err
	}
	ns.mixHash(message[start:])
	if err = ns.advance(); err != nil {
		return nil, err
	}
	return message, nil
}

// Recv processes one complete handshake message and returns its payload.
// Authentication, key agreement, size, and truncation errors permanently destroy the state.
func (ns *NoiseState) Recv(message []byte) (payload []byte, err error) {
	if err = ns.checkDirection(false); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			ns.Destroy()
		}
	}()
	if len(message) > MaxMessageLength {
		return nil, ErrCiphertextTooLong
	}
	for _, token := range ns.pattern.Messages[ns.messageIndex] {
		switch token {
		case TokenPSK:
			ns.mixKeyAndHash(ns.psk)
		case TokenE:
			if len(message) < PublicKeyLength {
				return nil, errors.New("noise: truncated ephemeral key")
			}
			ns.re = bytes.Clone(message[:PublicKeyLength])
			message = message[PublicKeyLength:]
			ns.mixHash(ns.re)
			if ns.isPskHandshake {
				ns.mixKeyNormal(ns.re)
			}
		case TokenS:
			klen := PublicKeyLength
			if ns.cs.HasKey() {
				klen += MacBytes
			}
			if len(message) < klen {
				return nil, errors.New("noise: truncated static key")
			}
			ns.rs, err = ns.decryptAndHash(message[:klen])
			if err != nil {
				return nil, err
			}
			message = message[klen:]
		default:
			if err = ns.mixDH(token); err != nil {
				return nil, err
			}
		}
	}
	payload, err = ns.decryptAndHash(message)
	if err != nil {
		return nil, err
	}
	if err = ns.advance(); err != nil {
		clear(payload)
		return nil, err
	}
	return payload, nil
}

func (ns *NoiseState) mixDH(token Token) error {
	useStatic := getKeyPattern(token, ns.initiator)
	local := ns.s
	if !useStatic.local {
		local = ns.e
	}
	remote := ns.rs
	if !useStatic.remote {
		remote = ns.re
	}
	return ns.mixKey(remote, local)
}

func (ns *NoiseState) advance() error {
	ns.messageIndex++
	if ns.messageIndex != len(ns.pattern.Messages) {
		return nil
	}
	ns.hash = ns.handshakeHash()
	keys, err := ns.split()
	if err != nil {
		return err
	}
	if ns.initiator {
		ns.tx, ns.rx = keys[0], keys[1]
	} else {
		ns.tx, ns.rx = keys[1], keys[0]
	}
	ns.complete = true
	ns.clearHandshake()
	return nil
}

func (ns *NoiseState) clearHandshake() {
	if ns.e != nil {
		clear(ns.e.SecretKey)
		ns.e = nil
	}
	clear(ns.re)
	ns.re = nil
	if ns.s != nil {
		clear(ns.s.SecretKey)
		ns.s.SecretKey = nil
	}
	clear(ns.psk)
	ns.psk = nil
	if ns.symmetricState != nil {
		ns.symmetricState.clear()
	}
}

// Destroy discards secrets and permanently disables the handshake and its Tx and Rx cipher states.
// Memory erasure is best effort; Go and the cipher implementation may retain internal key material.
func (ns *NoiseState) Destroy() {
	ns.clearHandshake()
	if ns.tx != nil {
		ns.tx.Clear()
	}
	if ns.rx != nil {
		ns.rx.Clear()
	}
	ns.tx, ns.rx = nil, nil
	clear(ns.rs)
	ns.rs = nil
	clear(ns.hash)
	ns.hash = nil
	ns.complete, ns.failed = false, true
}

// IsComplete reports whether the handshake completed successfully and has not been destroyed.
func (ns *NoiseState) IsComplete() bool {
	return ns.complete
}

// Hash returns a separate slice containing the final handshake hash, or nil before completion
// or after Destroy.
func (ns *NoiseState) Hash() []byte {
	return bytes.Clone(ns.hash)
}

// Tx returns the sending cipher state, or nil before completion or after Destroy.
// Repeated calls return the same state. The application must authorize the peer before use.
func (ns *NoiseState) Tx() *CipherState {
	return ns.tx
}

// Rx returns the receiving cipher state, or nil before completion or after Destroy.
// Repeated calls return the same state. The application must authorize the peer before use.
func (ns *NoiseState) Rx() *CipherState {
	return ns.rx
}

// StaticPublicKey returns a separate slice containing the local static public key, or
// nil if no static key is set.
func (ns *NoiseState) StaticPublicKey() []byte {
	if ns.s == nil {
		return nil
	}
	return bytes.Clone(ns.s.PublicKey)
}

// RemoteStaticPublicKey returns a separate slice containing the remote static public key,
// or nil if none is set.
// The key can be available before completion; the application must verify it against a trusted identity.
func (ns *NoiseState) RemoteStaticPublicKey() []byte {
	return bytes.Clone(ns.rs)
}

type keyPatternResult struct{ local, remote bool }

func getKeyPattern(token Token, initiator bool) (result keyPatternResult) {
	switch token {
	case TokenES:
		result.local, result.remote = !initiator, initiator
	case TokenSE:
		result.local, result.remote = initiator, !initiator
	case TokenSS:
		result.local, result.remote = true, true
	}
	return result
}

func hasPskToken(handshake [][]Token) bool {
	for _, msg := range handshake {
		if slices.Contains(msg, TokenPSK) {
			return true
		}
	}
	return false
}
