package reference

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	flynn "github.com/flynn/noise"
)

type Event struct {
	From  int    `json:"from"`
	Phase string `json:"phase"`
	Data  string `json:"data,omitempty"`
	Wire  string `json:"wire"`
}
type Vector struct {
	Mode        string    `json:"mode"`
	Profile     string    `json:"profile"`
	Application string    `json:"application"`
	Static      [2]string `json:"static"`
	Ephemeral   [2]string `json:"ephemeral"`
	PSK         string    `json:"psk,omitempty"`
	Hash        string    `json:"hash"`
	Events      []Event   `json:"events"`
}

// Vectors returns deterministic v1 transcripts with handshakes, confirmations, data, and close records in both directions.
func Vectors() ([]Vector, error) {
	var result []Vector
	for _, mode := range []string{"XX", "NNpsk0"} {
		for _, profile := range []string{"noise", "muxer"} {
			v := Vector{Mode: mode, Profile: profile, Application: Application}
			var hs [2]*flynn.HandshakeState
			var tx, rx [2]*flynn.CipherState
			for role := range 2 {
				key, err := Static(role)
				if err != nil {
					return nil, err
				}
				v.Static[role], v.Ephemeral[role] = hex.EncodeToString(key.Private), hex.EncodeToString(Ephemeral(role))
				hs[role], err = State(mode, profile, Application, role == 0, true)
				if err != nil {
					return nil, err
				}
			}
			if mode == "NNpsk0" {
				v.PSK = hex.EncodeToString(PSK())
			}
			steps := 3
			if mode == "NNpsk0" {
				steps = 2
			}
			for i := range steps {
				from, to := i%2, 1-i%2
				body, k1, k2, err := hs[from].WriteMessage(nil, nil)
				if err != nil {
					return nil, err
				}
				if k1 != nil {
					if from == 0 {
						tx[from], rx[from] = k1, k2
					} else {
						tx[from], rx[from] = k2, k1
					}
				}
				payload, k1, k2, err := hs[to].ReadMessage(nil, body)
				if err != nil {
					return nil, err
				}
				if len(payload) != 0 {
					return nil, fmt.Errorf("nonempty handshake payload")
				}
				if k1 != nil {
					if to == 0 {
						tx[to], rx[to] = k1, k2
					} else {
						tx[to], rx[to] = k2, k1
					}
				}
				v.Events = append(v.Events, Event{From: from, Phase: "handshake", Wire: hex.EncodeToString(Frame(body))})
			}
			if !bytes.Equal(hs[0].ChannelBinding(), hs[1].ChannelBinding()) {
				return nil, fmt.Errorf("hash mismatch")
			}
			v.Hash = hex.EncodeToString(hs[0].ChannelBinding())
			for _, phase := range []string{"confirm", "data", "data", "close"} {
				for from := range 2 {
					kind := byte(0)
					var data []byte
					switch phase {
					case "confirm":
						kind = 2
					case "close":
						kind = 1
					case "data":
						data = []byte(fmt.Sprintf("v1/%d/%d\x00", from, len(v.Events)))
						if profile == "muxer" {
							header := uint64(42<<4 | 3)
							if from == 1 {
								header = ^uint64(0)
							}
							body := binary.AppendUvarint(nil, header)
							body = append(body, data...)
							data = append(binary.AppendUvarint(nil, uint64(len(body))), body...)
						}
					}
					wire, err := Seal(tx[from], kind, data)
					if err != nil {
						return nil, err
					}
					plain, err := Open(rx[1-from], wire)
					if err != nil || !bytes.Equal(plain, append([]byte{kind}, data...)) {
						return nil, fmt.Errorf("record mismatch: %w", err)
					}
					v.Events = append(v.Events, Event{From: from, Phase: phase, Data: hex.EncodeToString(data), Wire: hex.EncodeToString(wire)})
				}
			}
			result = append(result, v)
		}
	}
	return result, nil
}
