package reference

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"
)

func TestVectorGenerationIsDeterministic(t *testing.T) {
	first, err := Vectors()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Vectors()
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || len(first) != 4 {
		t.Fatal("unstable or incomplete corpus")
	}
	for _, v := range first {
		confirmations, closes := [2]int{}, [2]int{}
		for _, e := range v.Events {
			switch e.Phase {
			case "confirm":
				confirmations[e.From]++
			case "close":
				closes[e.From]++
			}
		}
		if confirmations != [2]int{1, 1} || closes != [2]int{1, 1} {
			t.Fatal("missing handshake completion or shutdown")
		}
	}
}

func TestIndependentMuxerCodec(t *testing.T) {
	for _, m := range Messages(false) {
		var wire bytes.Buffer
		if err := WriteMessage(&wire, m); err != nil {
			t.Fatal(err)
		}
		got, err := ReadMessage(bufio.NewReader(&wire))
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != m.ID || got.Type != m.Type || !bytes.Equal(got.Data, m.Data) {
			t.Fatal("message changed")
		}
	}
	for _, wire := range [][]byte{
		{0}, {0x80}, {2, 0}, {1, 0x80}, binary.AppendUvarint(nil, ^uint64(0)),
	} {
		if _, err := ReadMessage(bufio.NewReader(bytes.NewReader(wire))); err == nil {
			t.Fatalf("accepted %x", wire)
		}
	}
}

func TestFrameBounds(t *testing.T) {
	for _, wire := range [][]byte{nil, {0}, {0, 16}, {255, 255}, {0, 17, 0}} {
		if _, err := ReadFrame(bytes.NewReader(wire), 17, 16401); err == nil {
			t.Fatal("bad frame accepted")
		}
	}
	if err := RequireEOF(bytes.NewReader(nil)); err != nil {
		t.Fatal(err)
	}
	if err := RequireEOF(bytes.NewReader([]byte{1})); err == nil {
		t.Fatal("extra data accepted as EOF")
	}
	if err := RequireEOF(errorReader{}); err == nil {
		t.Fatal("truncation accepted as EOF")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}
