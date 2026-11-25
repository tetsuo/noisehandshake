//go:build ignore

// Fixed ephemeral keys in this generator are only for known-answer tests.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"

	n "github.com/flynn/noise"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	data, err := os.ReadFile(os.Args[1])
	check(err)
	var corpus struct {
		Vectors []map[string]any `json:"vectors"`
	}
	check(json.Unmarshal(data, &corpus))
	var v, pskVector map[string]any
	for _, x := range corpus.Vectors {
		if x["protocol_name"] == "Noise_XX_25519_ChaChaPoly_BLAKE2b" {
			v = x
		}
		if x["protocol_name"] == "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2b" {
			pskVector = x
		}
	}
	dec := func(s string) []byte { b, err := hex.DecodeString(s); check(err); return b }
	v["protocol_name"] = "Noise_XXpsk0_25519_ChaChaPoly_BLAKE2b"
	v["init_psks"], v["resp_psks"] = pskVector["init_psks"], pskVector["resp_psks"]
	var hs [2]*n.HandshakeState
	for i, prefix := range []string{"init_", "resp_"} {
		kp, err := n.DH25519.GenerateKeypair(bytes.NewReader(dec(v[prefix+"static"].(string))))
		check(err)
		hs[i], err = n.NewHandshakeState(n.Config{
			CipherSuite: n.NewCipherSuite(n.DH25519, n.CipherChaChaPoly, n.HashBLAKE2b),
			Random:      bytes.NewReader(dec(v[prefix+"ephemeral"].(string))),
			Pattern:     n.HandshakeXX, Initiator: i == 0, Prologue: dec(v[prefix+"prologue"].(string)),
			PresharedKey: dec(v[prefix+"psks"].([]any)[0].(string)), PresharedKeyPlacement: 0, StaticKeypair: kp,
		})
		check(err)
	}
	var tx, rx [2]*n.CipherState
	for i, item := range v["messages"].([]any) {
		m := item.(map[string]any)
		payload := dec(m["payload"].(string))
		a, b := i%2, 1-i%2
		var ct, got []byte
		if i < 3 {
			var k1, k2 *n.CipherState
			ct, k1, k2, err = hs[a].WriteMessage(nil, payload)
			check(err)
			if k1 != nil {
				tx[a], rx[a] = k1, k2
			}
			got, k1, k2, err = hs[b].ReadMessage(nil, ct)
			check(err)
			if k1 != nil {
				tx[b], rx[b] = k2, k1
			}
		} else {
			ct, err = tx[a].Encrypt(nil, nil, payload)
			check(err)
			got, err = rx[b].Decrypt(nil, nil, ct)
			check(err)
		}
		if !bytes.Equal(payload, got) {
			panic("payload")
		}
		m["ciphertext"] = hex.EncodeToString(ct)
	}
	v["handshake_hash"] = hex.EncodeToString(hs[0].ChannelBinding())
	out := map[string]any{"vectors": []any{v}}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	check(enc.Encode(out))
}
