package noise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestKnownAnswerVectors(t *testing.T) {
	var vectors []map[string]json.RawMessage
	for _, file := range []string{"testdata/cacophony.json", "testdata/flynn-xxpsk0.json"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var corpus struct {
			Vectors []map[string]json.RawMessage `json:"vectors"`
		}
		if err := json.Unmarshal(data, &corpus); err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, corpus.Vectors...)
	}
	for _, v := range vectors {
		var name string
		if err := json.Unmarshal(v["protocol_name"], &name); err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			var err error
			decode := func(s string) []byte {
				b, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			get := func(field string) []byte {
				if v[field] == nil {
					return nil
				}
				var s string
				if err := json.Unmarshal(v[field], &s); err != nil {
					t.Fatal(err)
				}
				return decode(s)
			}
			p := standardPattern(strings.Split(name, "_")[1])
			var pair [2]*NoiseState
			for i, prefix := range []string{"init_", "resp_"} {
				cfg := &Config{}
				if secret := get(prefix + "static"); secret != nil {
					cfg.StaticKeypair, err = DefaultCurve.GenerateKeyPair(secret)
					if err != nil {
						t.Fatal(err)
					}
				}
				if psks := v[prefix+"psks"]; psks != nil {
					var values []string
					if err := json.Unmarshal(psks, &values); err != nil {
						t.Fatal(err)
					}
					cfg.PSK = decode(values[0])
				}
				pair[i], err = NewNoiseState(p, i == 0, cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(pair[i].Destroy)
				if err := pair[i].Initialize(get(prefix+"prologue"), get(prefix+"remote_static")); err != nil {
					t.Fatal(err)
				}
				pair[i].e, err = DefaultCurve.GenerateKeyPair(get(prefix + "ephemeral"))
				if err != nil {
					t.Fatal(err)
				}
			}
			var messages []struct{ Payload, Ciphertext string }
			if err := json.Unmarshal(v["messages"], &messages); err != nil {
				t.Fatal(err)
			}
			for i, m := range messages {
				a, b := pair[i%2], pair[1-i%2]
				payload := decode(m.Payload)
				var ct, got []byte
				if !a.IsComplete() {
					ct, err = a.Send(payload)
					if err == nil {
						got, err = b.Recv(ct)
					}
				} else {
					ct, err = a.Tx().Encrypt(nil, payload, nil)
					if err == nil {
						got, err = b.Rx().Decrypt(nil, ct, nil)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(ct, decode(m.Ciphertext)) {
					t.Fatalf("message %d ciphertext mismatch\ngot  %x\nwant %s", i, ct, m.Ciphertext)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("message %d payload mismatch", i)
				}
			}
			for _, ns := range pair {
				if !bytes.Equal(ns.Hash(), get("handshake_hash")) {
					t.Fatalf("hash mismatch: %x", ns.Hash())
				}
			}
		})
	}
}
