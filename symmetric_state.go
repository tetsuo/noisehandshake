package noise

type symmetricState struct {
	cs          CipherState
	curve       *Curve
	digest      []byte
	chainingKey []byte
}

func newSymmetricState(curve *Curve) *symmetricState {
	if curve == nil {
		curve = DefaultCurve
	}
	return &symmetricState{
		curve:       curve,
		digest:      make([]byte, hashLen),
		chainingKey: make([]byte, hashLen),
	}
}

func (ss *symmetricState) initializeSymmetric(protocolName []byte) {
	if len(protocolName) <= hashLen {
		copy(ss.chainingKey, protocolName)
		copy(ss.digest, protocolName)
		for i := len(protocolName); i < hashLen; i++ {
			ss.chainingKey[i] = 0
			ss.digest[i] = 0
		}
	} else {
		h := newBLAKE2b512()
		h.Write(protocolName)
		hashed := h.Sum(nil)
		copy(ss.chainingKey, hashed)
		copy(ss.digest, hashed)
	}
}

func (ss *symmetricState) mixHash(data []byte) {
	h := newBLAKE2b512()
	h.Write(ss.digest)
	h.Write(data)
	ss.digest = h.Sum(ss.digest[:0])
}

func (ss *symmetricState) mixKeyAndHash(key []byte) {
	outputs := hkdf(ss.chainingKey, key, nil, 3)
	defer clearOutputs(outputs)

	copy(ss.chainingKey, outputs[0])
	ss.mixHash(outputs[1])
	ss.cs.initializeKey(outputs[2][:32])
}

func (ss *symmetricState) mixKeyNormal(key []byte) {
	outputs := hkdf(ss.chainingKey, key, nil, 2)
	defer clearOutputs(outputs)

	copy(ss.chainingKey, outputs[0])
	ss.cs.initializeKey(outputs[1][:32])
}

func (ss *symmetricState) mixKey(remoteKey []byte, localKey *KeyPair) error {
	dh, err := ss.curve.DH(remoteKey, localKey)
	if err != nil {
		return err
	}

	defer clear(dh)
	ss.mixKeyNormal(dh)
	return nil
}

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	plaintext, err := ss.cs.Decrypt(nil, ciphertext, ss.digest)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return plaintext, nil
}

func (ss *symmetricState) handshakeHash() []byte {
	hash := make([]byte, hashLen)
	copy(hash, ss.digest)
	return hash
}

func (ss *symmetricState) split() ([]*CipherState, error) {
	outputs := hkdf(ss.chainingKey, nil, nil, 2)
	defer clearOutputs(outputs)

	k1, err := newCipherState(outputs[0][:32])
	if err != nil {
		return nil, err
	}
	k2, err := newCipherState(outputs[1][:32])
	if err != nil {
		return nil, err
	}

	ss.clear()

	return []*CipherState{k1, k2}, nil
}

func (ss *symmetricState) clear() {
	ss.cs.Clear()

	if ss.digest != nil {
		for i := range ss.digest {
			ss.digest[i] = 0
		}
	}
	if ss.chainingKey != nil {
		for i := range ss.chainingKey {
			ss.chainingKey[i] = 0
		}
	}

	ss.digest = nil
	ss.chainingKey = nil
	ss.curve = nil
}
