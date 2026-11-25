package reference

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Data returns n bytes with byte i equal to (31*i + seed) mod 256.
func Data(n, seed int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*31 + seed)
	}
	return p
}

type Message struct {
	ID   uint64
	Type byte
	Data []byte
}

func Messages(reply bool) []Message {
	seed := 17
	if reply {
		seed = 93
	}
	return []Message{
		{0, 0, nil},
		{(1 << 60) - 1, 15, Data(7, seed)},
		{42, 3, Data(4096, seed)},
		{8, 7, Data(16383, seed)},
		{1 << 59, 12, Data(65537, seed)},
	}
}

func ReadMessage(r *bufio.Reader) (Message, error) {
	size, err := binary.ReadUvarint(r)
	if err != nil {
		return Message{}, err
	}
	if size < 1 || size > 128*1024+10 {
		return Message{}, errors.New("invalid muxer body size")
	}
	body := make([]byte, int(size))
	if _, err := io.ReadFull(r, body); err != nil {
		return Message{}, err
	}
	header, n := binary.Uvarint(body)
	if n <= 0 {
		return Message{}, errors.New("invalid muxer header")
	}
	return Message{header >> 4, byte(header & 15), body[n:]}, nil
}
func WriteMessage(w io.Writer, m Message) error {
	body := binary.AppendUvarint(nil, m.ID<<4|uint64(m.Type))
	body = append(body, m.Data...)
	return WriteAll(w, append(binary.AppendUvarint(nil, uint64(len(body))), body...))
}
func RequireEOF(r io.Reader) error {
	var p [1]byte
	n, err := r.Read(p[:])
	if n != 0 || err != io.EOF {
		return fmt.Errorf("expected authenticated EOF: n=%d err=%v", n, err)
	}
	return nil
}

// ServeScenario reads the fixed request and authenticated EOF, then sends the fixed response.
// The fault selects malformed or truncated output. Request direction is independent of handshake role.
func ServeScenario(s *Stream, profile, fault string) error {
	if profile == "noise" {
		want := Data(2*RecordLimit+3, 17)
		got := make([]byte, len(want))
		if _, err := io.ReadFull(s, got); err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errors.New("stream request mismatch")
		}
		if err := RequireEOF(s); err != nil {
			return err
		}
	} else if profile == "muxer" {
		r := bufio.NewReader(s)
		for _, want := range Messages(false) {
			got, err := ReadMessage(r)
			if err != nil {
				return err
			}
			if got.ID != want.ID || got.Type != want.Type || !bytes.Equal(got.Data, want.Data) {
				return errors.New("muxer request mismatch")
			}
		}
		if err := RequireEOF(r); err != nil {
			return err
		}
	} else {
		return errors.New("unsupported profile")
	}
	switch fault {
	case "bad-tag":
		wire, err := Seal(s.tx, 0, []byte("unauthenticated plaintext must not escape"))
		if err != nil {
			return err
		}
		wire[len(wire)-1] ^= 1
		return WriteAll(s.rw, wire)
	case "replay-confirm":
		return WriteAll(s.rw, s.confirmation)
	case "", "truncate":
	default:
		return fmt.Errorf("unknown fault %q", fault)
	}
	if profile == "noise" {
		if err := WriteAll(s, Data(2*RecordLimit+3, 93)); err != nil {
			return err
		}
	} else {
		for _, m := range Messages(true) {
			if err := WriteMessage(s, m); err != nil {
				return err
			}
		}
	}
	if fault == "truncate" {
		// A socket EOF without a close record must be reported as truncation.
		return nil
	}
	return s.CloseWrite()
}
