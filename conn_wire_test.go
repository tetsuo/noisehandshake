package noise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
)

type wireEvent struct {
	From              int
	Phase, Data, Wire string
}
type wireVector struct {
	Mode, Profile, Application string
	Static, Ephemeral          [2]string
	PSK, Hash                  string
	Events                     []wireEvent
}

func wireHex(t *testing.T, s string) []byte {
	t.Helper()
	p, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The transcript must match even when I/O fragments split headers, keys, or tags.
type transcriptConn struct {
	memoryConn
	events                        []wireEvent
	frames                        [][]byte
	role, event, offset, fragment int
}

func (s *transcriptConn) Read(p []byte) (int, error) {
	if s.event == len(s.events) {
		return 0, io.EOF
	}
	if s.events[s.event].From == s.role {
		return 0, fmt.Errorf("event %d: unexpected read", s.event)
	}
	n := min(len(p), len(s.frames[s.event])-s.offset)
	if s.fragment > 0 {
		n = min(n, s.fragment)
	}
	copy(p, s.frames[s.event][s.offset:s.offset+n])
	s.advance(n)
	return n, nil
}
func (s *transcriptConn) Write(p []byte) (int, error) {
	if s.event == len(s.events) || s.events[s.event].From != s.role {
		return 0, fmt.Errorf("event %d: unexpected write", s.event)
	}
	n := min(len(p), len(s.frames[s.event])-s.offset)
	if s.fragment > 0 {
		n = min(n, s.fragment)
	}
	want := s.frames[s.event][s.offset : s.offset+n]
	if !bytes.Equal(p[:n], want) {
		return 0, fmt.Errorf("event %d offset %d: got %x want %x", s.event, s.offset, p[:n], want)
	}
	s.advance(n)
	return n, nil
}
func (s *transcriptConn) advance(n int) {
	s.offset += n
	if s.offset == len(s.frames[s.event]) {
		s.event++
		s.offset = 0
	}
}

func TestFullWireVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/wire-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []wireVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 4 {
		t.Fatal("missing mode/profile vectors")
	}
	for _, v := range vectors {
		for role := range 2 {
			for _, fragment := range []int{0, 1, 7} {
				t.Run(fmt.Sprintf("%s/%s/role=%d/fragment=%d", v.Mode, v.Profile, role, fragment), func(t *testing.T) {
					var err error
					cfg := &Config{}
					if v.Mode == "XX" {
						cfg.StaticKeypair, err = DefaultCurve.GenerateKeyPair(wireHex(t, v.Static[role]))
						if err != nil {
							t.Fatal(err)
						}
					} else {
						cfg.PSK = wireHex(t, v.PSK)
					}
					ns, err := NewNoiseState(standardPattern(v.Mode), role == 0, cfg)
					if err != nil {
						t.Fatal(err)
					}
					defer ns.Destroy()
					prologue := streamPrologue
					if v.Profile == "muxer" {
						prologue += "muxer/secure/v1;"
					}
					if err := ns.Initialize([]byte(prologue+v.Application), nil); err != nil {
						t.Fatal(err)
					}
					// Fixed ephemeral keys are required to reproduce the fixture bytes.
					ns.e, err = DefaultCurve.GenerateKeyPair(wireHex(t, v.Ephemeral[role]))
					if err != nil {
						t.Fatal(err)
					}
					raw := &transcriptConn{events: v.Events, role: role, fragment: fragment}
					for _, e := range v.Events {
						raw.frames = append(raw.frames, wireHex(t, e.Wire))
					}
					for !ns.IsComplete() {
						e := v.Events[raw.event]
						if e.Phase != "handshake" {
							t.Fatal("unexpected handshake event")
						}
						if e.From == role {
							body, err := ns.Send(nil)
							if err != nil {
								t.Fatal(err)
							}
							writeHandshake(t, raw, body)
						} else {
							if _, err := ns.Recv(readHandshake(t, raw)); err != nil {
								t.Fatal(err)
							}
						}
					}
					if !bytes.Equal(ns.Hash(), wireHex(t, v.Hash)) {
						t.Fatal("transcript hash mismatch")
					}
					if err := confirmKeys(raw, ns.Tx(), ns.Rx(), role == 0); err != nil {
						t.Fatal(err)
					}
					c := &Conn{raw: raw, tx: ns.Tx(), rx: ns.Rx()}
					defer c.Close()
					for raw.event < len(v.Events) {
						e := v.Events[raw.event]
						data := wireHex(t, e.Data)
						if e.From == role {
							if e.Phase == "close" {
								if err := c.CloseWrite(); err != nil {
									t.Fatal(err)
								}
								if _, err := c.Write([]byte{1}); err != net.ErrClosed {
									t.Fatal(err)
								}
							} else if n, err := c.Write(data); err != nil || n != len(data) {
								t.Fatal(n, err)
							}
						} else if e.Phase == "close" {
							if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
								t.Fatal(n, err)
							}
						} else {
							got := make([]byte, len(data))
							if _, err := io.ReadFull(c, got); err != nil {
								t.Fatal(err)
							}
							if !bytes.Equal(got, data) {
								t.Fatal("application bytes mismatch")
							}
						}
					}
					if raw.offset != 0 {
						t.Fatal("partial final frame")
					}
				})
			}
		}
	}
}
