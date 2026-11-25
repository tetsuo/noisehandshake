package noise

import (
	"bytes"
	"math"
	"testing"
)

func TestAuditMissingPSK(t *testing.T) {
	if _, err := NewNoiseState(PatternNNpsk0, true, nil); err == nil {
		t.Fatal("missing PSK accepted")
	}
}
func TestAuditNonceExhaustion(t *testing.T) {
	cs, _ := newCipherState(make([]byte, 32))
	cs.nonce = math.MaxUint64
	if _, err := cs.Encrypt(nil, []byte("secret"), nil); err == nil {
		t.Fatal("reserved nonce used; counter wrapped")
	}
}
func TestAuditOversizedEncrypt(t *testing.T) {
	cs, _ := newCipherState(make([]byte, 32))
	dst := bytes.Repeat([]byte{0x5a}, MaxMessageLength+32)
	before := bytes.Clone(dst)
	if _, err := cs.Encrypt(dst[:0], make([]byte, MaxMessageLength), nil); err == nil {
		t.Fatal("oversize accepted")
	}
	if !bytes.Equal(dst, before) && cs.nonce == 0 {
		t.Fatal("ciphertext exposed in dst; next call reuses nonce")
	}
}
func TestAuditCallerPSK(t *testing.T) {
	psk := bytes.Repeat([]byte{0x42}, 32)
	cfg := &Config{PSK: psk}
	a, _ := NewNoiseState(PatternNNpsk0, true, cfg)
	b, _ := NewNoiseState(PatternNNpsk0, false, cfg)
	a.Initialize(nil, nil)
	b.Initialize(nil, nil)
	m, err := a.Send(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Recv(m); err != nil {
		t.Fatal(err)
	}
	m, err = b.Send(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Recv(m); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(psk, bytes.Repeat([]byte{0x42}, 32)) {
		t.Fatal("caller PSK zeroed: next session uses public all-zero PSK")
	}
}
func TestAuditRecoveryAfterFailedAuthentication(t *testing.T) {
	a, _ := NewNoiseState(PatternXX, true, nil)
	a.Initialize(nil, nil)
	a.Send(nil)
	e, _ := DefaultCurve.GenerateKeyPair(nil)
	if _, err := a.Recv(e.PublicKey); err == nil {
		t.Fatal("malformed second message accepted")
	}
	if _, err := a.Send(nil); err == nil || a.IsComplete() {
		t.Fatal("handshake completed despite missing responder identity/authentication")
	}
}
