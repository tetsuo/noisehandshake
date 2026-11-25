// Package reference implements the v1 stream protocol for interoperability tests.
// It uses public test credentials and must not be deployed as a service.
package reference

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	flynn "github.com/flynn/noise"
)

const (
	Prefix      = "noise-stream/v1;records=16384;types=data,close;confirm=1;"
	Application = "full-wire-interop/v1"
	RecordLimit = 16384
)

func Prologue(profile, application string) ([]byte, error) {
	switch profile {
	case "noise":
		return []byte(Prefix + application), nil
	case "muxer":
		return []byte(Prefix + "muxer/secure/v1;" + application), nil
	default:
		return nil, fmt.Errorf("unknown profile %q", profile)
	}
}

// Test credentials: role 0 is initiator, role 1 is responder.
func Static(role int) (flynn.DHKey, error) {
	return flynn.DH25519.GenerateKeypair(bytes.NewReader(bytes.Repeat([]byte{byte(0x11 + role)}, 32)))
}
func PSK() []byte               { return bytes.Repeat([]byte{0x42}, 32) }
func Ephemeral(role int) []byte { return bytes.Repeat([]byte{byte(0x31 + role)}, 32) }

func State(mode, profile, application string, initiator, deterministic bool) (*flynn.HandshakeState, error) {
	prologue, err := Prologue(profile, application)
	if err != nil {
		return nil, err
	}
	role := 1
	if initiator {
		role = 0
	}
	cfg := flynn.Config{
		CipherSuite: flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2b),
		Initiator:   initiator, Prologue: prologue,
	}
	if deterministic {
		cfg.Random = bytes.NewReader(Ephemeral(role))
	}
	switch mode {
	case "XX":
		cfg.Pattern = flynn.HandshakeXX
		cfg.StaticKeypair, err = Static(role)
		if err != nil {
			return nil, err
		}
	case "NNpsk0":
		cfg.Pattern = flynn.HandshakeNN
		cfg.PresharedKey, cfg.PresharedKeyPlacement = PSK(), 0
	default:
		return nil, fmt.Errorf("unknown mode %q", mode)
	}
	return flynn.NewHandshakeState(cfg)
}

func Frame(body []byte) []byte {
	wire := make([]byte, 2, len(body)+2)
	binary.BigEndian.PutUint16(wire, uint16(len(body)))
	return append(wire, body...)
}
func WriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func ReadFrame(r io.Reader, min, max int) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n < min || n > max {
		return nil, fmt.Errorf("invalid frame length: %d", n)
	}
	wire := make([]byte, 2+n)
	copy(wire, header[:])
	_, err := io.ReadFull(r, wire[2:])
	return wire, err
}
func Seal(cs *flynn.CipherState, kind byte, data []byte) ([]byte, error) {
	plain := append([]byte{kind}, data...)
	wire := make([]byte, 2)
	binary.BigEndian.PutUint16(wire, uint16(len(plain)+16))
	return cs.Encrypt(wire, wire[:2], plain)
}
func Open(cs *flynn.CipherState, wire []byte) ([]byte, error) {
	return cs.Decrypt(nil, wire[:2], wire[2:])
}

// Connect authenticates a stream with the fixed test credentials and confirms both transport keys.
func Connect(rw io.ReadWriter, mode, profile, application string, initiator bool) (*Stream, error) {
	hs, err := State(mode, profile, application, initiator, false)
	if err != nil {
		return nil, err
	}
	lengths := []int{32, 96, 64}
	if mode == "NNpsk0" {
		lengths = []int{48, 48}
	}
	var k1, k2 *flynn.CipherState
	for i, size := range lengths {
		var payload []byte
		if (i%2 == 0) == initiator {
			payload, k1, k2, err = hs.WriteMessage(nil, nil)
			if err == nil {
				err = WriteAll(rw, Frame(payload))
			}
		} else {
			var wire []byte
			wire, err = ReadFrame(rw, size, size)
			if err == nil {
				payload, k1, k2, err = hs.ReadMessage(nil, wire[2:])
			}
			if err == nil && len(payload) != 0 {
				err = errors.New("unexpected handshake payload")
			}
			if err == nil && mode == "XX" && len(hs.PeerStatic()) != 0 {
				remote := 0
				if initiator {
					remote = 1
				}
				pin, e := Static(remote)
				if e != nil {
					return nil, e
				}
				if subtle.ConstantTimeCompare(pin.Public, hs.PeerStatic()) != 1 {
					err = errors.New("untrusted identity")
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if k1 == nil || k2 == nil {
		return nil, errors.New("incomplete handshake")
	}
	s := &Stream{rw: rw, tx: k1, rx: k2, Hash: bytes.Clone(hs.ChannelBinding())}
	if !initiator {
		s.tx, s.rx = k2, k1
	}
	for step := range 2 {
		if (step == 0) == initiator {
			err = s.send(2, nil)
		} else {
			var wire, plain []byte
			wire, err = ReadFrame(rw, 17, 17)
			if err == nil {
				plain, err = Open(s.rx, wire)
			}
			if err == nil && !bytes.Equal(plain, []byte{2}) {
				err = errors.New("bad key confirmation")
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

type Stream struct {
	rw           io.ReadWriter
	tx, rx       *flynn.CipherState
	Hash         []byte
	pending      []byte
	confirmation []byte
	ended        bool
}

func (s *Stream) send(kind byte, data []byte) error {
	wire, err := Seal(s.tx, kind, data)
	if err != nil {
		return err
	}
	if kind == 2 {
		s.confirmation = bytes.Clone(wire)
	}
	return WriteAll(s.rw, wire)
}
func (s *Stream) CloseWrite() error { return s.send(1, nil) }
func (s *Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), RecordLimit)
		if err := s.send(0, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.ended {
		return 0, io.EOF
	}
	if len(s.pending) == 0 {
		wire, err := ReadFrame(s.rw, 17, RecordLimit+17)
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		plain, err := Open(s.rx, wire)
		if err != nil {
			return 0, err
		}
		switch {
		case len(plain) > 1 && plain[0] == 0:
			s.pending = plain[1:]
		case len(plain) == 1 && plain[0] == 1:
			s.ended = true
			return 0, io.EOF
		default:
			return 0, errors.New("invalid record type or payload")
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}
