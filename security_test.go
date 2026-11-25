package noise

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func testStates(t testing.TB, p *HandshakePattern, cfg *Config) (*NoiseState, *NoiseState) {
	t.Helper()
	a, err := NewNoiseState(p, true, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewNoiseState(p, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var remote []byte
	if len(p.Preshare) > 0 {
		remote = b.StaticPublicKey()
	}
	if err = a.Initialize([]byte("test"), remote); err != nil {
		t.Fatal(err)
	}
	if err = b.Initialize([]byte("test"), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Destroy)
	t.Cleanup(b.Destroy)
	return a, b
}

func testConfig(p *HandshakePattern) *Config {
	if hasPskToken(p.Messages) {
		return &Config{PSK: bytes.Repeat([]byte{0x42}, 32)}
	}
	return nil
}

func exchange(t testing.TB, sender, receiver *NoiseState, payload []byte) []byte {
	t.Helper()
	m, err := sender.Send(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := receiver.Recv(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	return m
}

var allPatterns = []*HandshakePattern{PatternNN, PatternNNpsk0, PatternXX, PatternXXpsk0, PatternIK, PatternXK}

func TestKeyOwnership(t *testing.T) {
	key, err := DefaultCurve.GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Clone(key.SecretKey)
	psk := bytes.Repeat([]byte{0x42}, 32)
	cfg := &Config{StaticKeypair: key, PSK: psk}
	for range 2 {
		a, b := testStates(t, PatternXXpsk0, cfg)
		for range 3 {
			exchange(t, a, b, nil)
			a, b = b, a
		}
		if !a.complete || !b.complete || !bytes.Equal(a.Hash(), b.Hash()) {
			t.Fatal("incomplete handshake")
		}
	}
	if !bytes.Equal(secret, key.SecretKey) || !bytes.Equal(psk, bytes.Repeat([]byte{0x42}, 32)) || cfg.Curve != nil {
		t.Fatal("caller configuration was modified")
	}
	for i := range 8 {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			t.Parallel()
			a, b := testStates(t, PatternXXpsk0, cfg)
			for range 3 {
				exchange(t, a, b, nil)
				a, b = b, a
			}
		})
	}
}

func TestConfigurationValidation(t *testing.T) {
	for _, p := range allPatterns {
		if hasPskToken(p.Messages) {
			for _, psk := range [][]byte{nil, {}, make([]byte, 31), make([]byte, 33)} {
				if _, err := NewNoiseState(p, true, &Config{PSK: psk}); err == nil {
					t.Fatal("missing/invalid PSK accepted")
				}
			}
		} else if _, err := NewNoiseState(p, true, &Config{PSK: make([]byte, 32)}); err == nil {
			t.Fatal("unused PSK accepted")
		}
	}
	for _, p := range []*HandshakePattern{nil, {}, {Name: "XX"}, {Name: "NN", Messages: [][]Token{{TokenE}, {TokenS}}}} {
		if _, err := NewNoiseState(p, true, nil); !errors.Is(err, ErrInvalidPattern) {
			t.Fatalf("pattern: %v", err)
		}
	}
	kp, _ := DefaultCurve.GenerateKeyPair(nil)
	for _, key := range []*KeyPair{{}, {SecretKey: kp.SecretKey}, {PublicKey: kp.PublicKey}, {PublicKey: make([]byte, 32), SecretKey: kp.SecretKey}} {
		if _, err := NewNoiseState(PatternXX, true, &Config{StaticKeypair: key}); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
	if _, err := DefaultCurve.DH(make([]byte, 32), nil); err == nil {
		t.Fatal("nil DH key accepted")
	}
	for _, pub := range [][]byte{nil, make([]byte, 31), make([]byte, 33), make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		if _, err := DefaultCurve.DH(pub, kp); err == nil {
			t.Fatal("invalid/low-order DH key accepted")
		}
	}
}

func TestHandshakeLifecycle(t *testing.T) {
	var zero NoiseState
	if err := zero.Initialize(nil, nil); err == nil {
		t.Fatal("zero state initialized")
	}
	if _, err := zero.Send(nil); err == nil {
		t.Fatal("zero state sent")
	}
	zero.Destroy()
	for _, initiator := range []bool{true, false} {
		ns, _ := NewNoiseState(PatternNN, initiator, nil)
		if _, err := ns.Send(nil); err == nil {
			t.Fatal("Send before Initialize")
		}
		if _, err := ns.Recv(nil); err == nil {
			t.Fatal("Recv before Initialize")
		}
		if err := ns.Initialize(nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := ns.Initialize(nil, nil); err == nil {
			t.Fatal("second Initialize")
		}
		if initiator {
			if _, err := ns.Recv(nil); err == nil {
				t.Fatal("wrong direction")
			}
			if _, err := ns.Send(nil); err != nil {
				t.Fatal(err)
			}
			if _, err := ns.Send(nil); err == nil {
				t.Fatal("two consecutive sends")
			}
		}
		if _, err := ns.Recv(nil); err == nil {
			t.Fatal("empty message accepted")
		}
		assertFailed(t, ns)
	}
	for _, remote := range [][]byte{nil, {}, make([]byte, 31), make([]byte, 33)} {
		ns, _ := NewNoiseState(PatternIK, true, nil)
		if err := ns.Initialize(nil, remote); err == nil {
			t.Fatal("invalid preshare accepted")
		}
		if err := ns.Initialize(nil, make([]byte, 32)); err == nil {
			t.Fatal("retried failed initialization")
		}
		assertFailed(t, ns)
	}
	ns, _ := NewNoiseState(PatternXX, true, nil)
	if err := ns.Initialize(nil, make([]byte, 32)); err == nil {
		t.Fatal("XX remoteStatic silently ignored")
	}
}

func assertFailed(t testing.TB, ns *NoiseState) {
	t.Helper()
	if ns.IsComplete() || ns.Tx() != nil || ns.Rx() != nil || ns.Hash() != nil {
		t.Fatal("failed state exported keys")
	}
	if _, err := ns.Send(nil); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("retry Send: %v", err)
	}
	if _, err := ns.Recv(make([]byte, 96)); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("retry Recv: %v", err)
	}
	if ns.e != nil || ns.psk != nil || (ns.s != nil && ns.s.SecretKey != nil) || ns.cs.HasKey() {
		t.Fatal("handshake secrets retained")
	}
}

func TestPatternAndConfigCopies(t *testing.T) {
	p := standardPattern("NNpsk0")
	cfg := testConfig(p)
	a, b := testStates(t, p, cfg)
	p.Name = "invalid"
	p.Messages[0][0] = TokenSS
	clear(cfg.PSK)
	exchange(t, a, b, nil)
	exchange(t, b, a, nil)
	if !a.complete || !b.complete {
		t.Fatal("configuration not copied")
	}
}

func TestHandshakeTruncationAndTampering(t *testing.T) {
	for _, p := range allPatterns {
		t.Run(p.Name, func(t *testing.T) {
			for step := range p.Messages {
				a, b := testStates(t, p, testConfig(p))
				for range step {
					exchange(t, a, b, nil)
					a, b = b, a
				}
				size, err := a.messageSize(0)
				if err != nil {
					t.Fatal(err)
				}
				for cut := range size {
					a, b := testStates(t, p, testConfig(p))
					for range step {
						exchange(t, a, b, nil)
						a, b = b, a
					}
					m, err := a.Send(nil)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = b.Recv(m[:cut]); err == nil {
						t.Fatalf("step %d cut %d accepted", step, cut)
					}
					assertFailed(t, b)
				}
				for pos := range size {
					a, b := testStates(t, p, testConfig(p))
					var failure error
					for i := range p.Messages {
						m, err := a.Send(nil)
						if err != nil {
							failure = err
							break
						}
						if i == step {
							m[pos] ^= 0x80
						}
						if _, err = b.Recv(m); err != nil {
							failure = err
							assertFailed(t, b)
							break
						}
						a, b = b, a
					}
					if failure == nil {
						t.Fatalf("tampering step %d position %d accepted", step, pos)
					}
				}
			}
		})
	}
}

func TestWholeHandshakeMessageLimit(t *testing.T) {
	for _, p := range allPatterns {
		for step := range p.Messages {
			for _, extra := range []int{0, 1} {
				a, b := testStates(t, p, testConfig(p))
				for range step {
					exchange(t, a, b, nil)
					a, b = b, a
				}
				overhead, _ := a.messageSize(0)
				payload := make([]byte, MaxMessageLength-overhead+extra)
				m, err := a.Send(payload)
				if extra == 1 {
					if !errors.Is(err, ErrCiphertextTooLong) || m != nil {
						t.Fatal("oversized handshake accepted")
					}
					assertFailed(t, a)
				} else {
					if err != nil || len(m) != MaxMessageLength {
						t.Fatalf("boundary: %d %v", len(m), err)
					}
					got, err := b.Recv(m)
					if err != nil || !bytes.Equal(got, payload) {
						t.Fatalf("boundary receive: %v", err)
					}
				}
			}
		}
	}
	_, b := testStates(t, PatternNN, nil)
	if _, err := b.Recv(make([]byte, MaxMessageLength+1)); !errors.Is(err, ErrCiphertextTooLong) {
		t.Fatal(err)
	}
	assertFailed(t, b)
}

func TestCipherLimitsAndNonceExhaustion(t *testing.T) {
	for _, key := range [][]byte{nil, make([]byte, 32)} {
		tx, _ := newCipherState(key)
		rx, _ := newCipherState(key)
		limit := MaxMessageLength
		if key != nil {
			limit -= MacBytes
		}
		dst := bytes.Repeat([]byte{0x5a}, MaxMessageLength+50)
		if out, err := tx.Encrypt(dst[:4], make([]byte, limit+1), nil); !errors.Is(err, ErrCiphertextTooLong) || out != nil {
			t.Fatal("oversize encrypt")
		}
		if !bytes.Equal(dst, bytes.Repeat([]byte{0x5a}, len(dst))) || tx.nonce != 0 {
			t.Fatal("error changed output/nonce")
		}
		ct, err := tx.Encrypt(dst[:4], make([]byte, limit), nil)
		if err != nil || len(ct) != MaxMessageLength+4 {
			t.Fatal("boundary encryption", err)
		}
		if _, err := rx.Decrypt(nil, ct[4:], nil); err != nil {
			t.Fatal(err)
		}
		if _, err := rx.Decrypt(nil, make([]byte, MaxMessageLength+1), nil); !errors.Is(err, ErrCiphertextTooLong) {
			t.Fatal(err)
		}
	}
	tx, _ := newCipherState(make([]byte, 32))
	rx, _ := newCipherState(make([]byte, 32))
	tx.nonce, rx.nonce = math.MaxUint64-1, math.MaxUint64-1
	ct, err := tx.Encrypt(nil, []byte("last"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rx.Decrypt(nil, ct, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := tx.Encrypt(nil, nil, nil); !errors.Is(err, ErrNonceExhausted) {
			t.Fatal(err)
		}
		if _, err := rx.Decrypt(nil, ct, nil); !errors.Is(err, ErrNonceExhausted) {
			t.Fatal(err)
		}
	}
	tx.Clear()
	rx.Clear()
	if _, err := tx.Encrypt(nil, []byte("secret"), nil); !errors.Is(err, ErrCipherCleared) {
		t.Fatal("clear leaked plaintext")
	}
	if _, err := rx.Decrypt(nil, []byte("secret"), nil); !errors.Is(err, ErrCipherCleared) {
		t.Fatal("cleared decrypt accepted plaintext")
	}
}

func TestCipherAuthenticationAndAllocations(t *testing.T) {
	tx, _ := newCipherState(make([]byte, 32))
	rx, _ := newCipherState(make([]byte, 32))
	ct, _ := tx.Encrypt(nil, []byte("secret"), []byte("ad"))
	for _, bad := range [][]byte{nil, ct[:len(ct)-1], append(bytes.Clone(ct), 0)} {
		if out, err := rx.Decrypt(nil, bad, []byte("ad")); err == nil || out != nil || rx.nonce != 0 {
			t.Fatal("bad tag changed nonce or exposed output")
		}
	}
	if _, err := rx.Decrypt(nil, ct, []byte("wrong")); err == nil {
		t.Fatal("wrong AD accepted")
	}
	if _, err := rx.Decrypt(nil, ct, []byte("ad")); err != nil {
		t.Fatal(err)
	}
	if _, err := rx.Decrypt(nil, ct, []byte("ad")); err == nil {
		t.Fatal("replay accepted")
	}
	p := make([]byte, 1024)
	buf := make([]byte, 0, len(p)+MacBytes)
	out := make([]byte, 0, len(p))
	if allocs := testing.AllocsPerRun(100, func() {
		ct, err := tx.Encrypt(buf[:0], p, nil)
		if err != nil {
			panic(err)
		}
		if _, err = rx.Decrypt(out[:0], ct, nil); err != nil {
			panic(err)
		}
	}); allocs != 0 {
		t.Fatalf("transport allocations: %v", allocs)
	}
}

func FuzzHandshake(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte{})
	f.Add(uint8(3), uint8(1), make([]byte, 96))
	f.Add(uint8(4), uint8(0), make([]byte, 32))
	f.Fuzz(func(t *testing.T, pattern, step uint8, input []byte) {
		p := allPatterns[int(pattern)%len(allPatterns)]
		a, b := testStates(t, p, testConfig(p))
		for range int(step) % len(p.Messages) {
			exchange(t, a, b, nil)
			a, b = b, a
		}
		if _, err := b.Recv(input); err != nil {
			assertFailed(t, b)
		}
	})
}
