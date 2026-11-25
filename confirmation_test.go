package noise

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func writeHandshake(t *testing.T, raw net.Conn, message []byte) {
	t.Helper()
	wire := make([]byte, 2, 2+len(message))
	binary.BigEndian.PutUint16(wire, uint16(len(message)))
	if err := writeAll(raw, append(wire, message...)); err != nil {
		t.Fatal(err)
	}
}

func readHandshake(t *testing.T, raw net.Conn) []byte {
	t.Helper()
	var header [2]byte
	if _, err := io.ReadFull(raw, header[:]); err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > 96 {
		t.Fatal("unexpected handshake length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(raw, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestReplayedPSKOpenerNeedsFreshKeyConfirmation(t *testing.T) {
	psk := bytes.Repeat([]byte{42}, 32)
	ns, err := NewNoiseState(PatternNNpsk0, true, &Config{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Destroy()
	if err := ns.Initialize([]byte(streamPrologue), nil); err != nil {
		t.Fatal(err)
	}
	opener, err := ns.Send(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A recorded opener cannot prove possession of keys for a fresh session.
	var previous []byte
	for range 2 {
		a, b := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		ch := make(chan connResult, 1)
		go func() { c, err := Server(ctx, a, &ConnConfig{PSK: psk}); ch <- connResult{c, err} }()
		b.SetDeadline(time.Now().Add(time.Second))
		writeHandshake(t, b, opener)
		response := readHandshake(t, b)
		if bytes.Equal(previous, response) {
			t.Fatal("server reused its ephemeral")
		}
		previous = response
		select {
		case result := <-ch:
			if result.conn != nil {
				result.conn.Close()
				t.Fatal("replayed opener authenticated a connection without fresh key confirmation")
			}
			if result.err == nil {
				t.Fatal("missing confirmation accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("confirmation did not honor handshake timeout")
		}
		cancel()
		b.Close()
	}
}

func TestConfirmationIsAuthenticatedAndTyped(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-type", "bad-tag", "bad-length"} {
		t.Run(kind, func(t *testing.T) {
			psk := bytes.Repeat([]byte{42}, 32)
			a, b := net.Pipe()
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ch := make(chan connResult, 1)
			go func() { c, err := Server(ctx, a, &ConnConfig{PSK: psk}); ch <- connResult{c, err} }()
			ns, err := NewNoiseState(PatternNNpsk0, true, &Config{PSK: psk})
			if err != nil {
				t.Fatal(err)
			}
			defer ns.Destroy()
			if err := ns.Initialize([]byte(streamPrologue), nil); err != nil {
				t.Fatal(err)
			}
			message, err := ns.Send(nil)
			if err != nil {
				t.Fatal(err)
			}
			writeHandshake(t, b, message)
			if _, err := ns.Recv(readHandshake(t, b)); err != nil {
				t.Fatal(err)
			}
			typ := handshakeConfirm
			if kind == "wrong-type" {
				typ = recordClose
			}
			wire := testRecord(t, ns.Tx(), typ, nil)
			if kind == "bad-tag" {
				wire[len(wire)-1] ^= 1
			}
			if kind == "bad-length" {
				wire[1]++
			}
			writeErr := writeAll(b, wire)
			if kind == "valid" {
				if writeErr != nil {
					t.Fatal(writeErr)
				}
				var response [19]byte
				if _, err := io.ReadFull(b, response[:]); err != nil {
					t.Fatal(err)
				}
				plain, err := ns.Rx().Decrypt(nil, response[2:], response[:2])
				if err != nil || !bytes.Equal(plain, []byte{handshakeConfirm}) {
					t.Fatal("bad server confirmation", err)
				}
			}
			result := <-ch
			if kind == "valid" {
				if result.err != nil {
					t.Fatal(result.err)
				}
				if result.conn.tx.nonce != 1 || result.conn.rx.nonce != 1 {
					t.Fatal("confirmation did not consume nonce zero")
				}
				result.conn.Close()
			} else if result.err == nil || result.conn != nil {
				if result.conn != nil {
					result.conn.Close()
				}
				t.Fatal("invalid confirmation accepted")
			}
		})
	}
}

func TestVerifierPanicClosesOwnedConnection(t *testing.T) {
	ca, cb := connConfigs(t, false)
	ca.VerifyPeer = func([]byte) error { panic("verifier panic") }
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ch := make(chan connResult, 1)
	go func() { c, err := Server(context.Background(), b, cb); ch <- connResult{c, err} }()
	var caught any
	func() {
		defer func() { caught = recover() }()
		Client(context.Background(), a, ca)
	}()
	if caught != "verifier panic" {
		t.Fatal("application panic was swallowed", caught)
	}
	select {
	case result := <-ch:
		if result.conn != nil {
			result.conn.Close()
			t.Fatal("peer authenticated after panic")
		}
		if result.err == nil {
			t.Fatal("peer did not observe closure")
		}
	case <-time.After(time.Second):
		t.Fatal("constructor leaked owned socket after panic")
	}
}

func TestClientObservesServerAuthorizationRejection(t *testing.T) {
	ca, cb := connConfigs(t, false)
	cb.PeerStatic = make([]byte, 32)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ch := make(chan connResult, 1)
	go func() { c, err := Server(context.Background(), b, cb); ch <- connResult{c, err} }()
	c, err := Client(context.Background(), a, ca)
	if c != nil {
		c.Close()
		t.Fatal("client returned before responder authorization")
	}
	if err == nil {
		t.Fatal("missing responder confirmation accepted")
	}
	server := <-ch
	if server.conn != nil || !errors.Is(server.err, ErrAuthentication) {
		t.Fatal("server accepted identity", server.err)
	}
}
