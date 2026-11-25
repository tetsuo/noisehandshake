package noise

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type connResult struct {
	conn *Conn
	err  error
}

func connConfigs(t testing.TB, psk bool) (*ConnConfig, *ConnConfig) {
	t.Helper()
	if psk {
		cfg := &ConnConfig{PSK: bytes.Repeat([]byte{0x42}, 32)}
		return cfg, cfg
	}
	a, err := DefaultCurve.GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DefaultCurve.GenerateKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &ConnConfig{StaticKeypair: a, PeerStatic: b.PublicKey}, &ConnConfig{StaticKeypair: b, PeerStatic: a.PublicKey}
}

func connPair(t testing.TB, ca, cb *ConnConfig) (*Conn, *Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	ch := make(chan connResult, 1)
	go func() { c, err := Server(context.Background(), b, cb); ch <- connResult{c, err} }()
	client, err := Client(context.Background(), a, ca)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server := <-ch
	if server.err != nil {
		t.Fatal(server.err)
	}
	t.Cleanup(func() { server.conn.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := server.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client, server.conn
}

func TestConnRoundTrip(t *testing.T) {
	for _, psk := range []bool{false, true} {
		t.Run(fmt.Sprint(psk), func(t *testing.T) {
			ca, cb := connConfigs(t, psk)
			a, b := connPair(t, ca, cb)
			if !bytes.Equal(a.HandshakeHash(), b.HandshakeHash()) {
				t.Fatal("hash mismatch")
			}
			if !psk && (!bytes.Equal(a.RemoteStaticPublicKey(), cb.StaticKeypair.PublicKey) || !bytes.Equal(b.RemoteStaticPublicKey(), ca.StaticKeypair.PublicKey)) {
				t.Fatal("peer mismatch")
			}
			var want []byte
			chunks := [][]byte{nil, {42}, bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, RecordPayloadSize-1), bytes.Repeat([]byte{3}, RecordPayloadSize), bytes.Repeat([]byte{4}, RecordPayloadSize+1), bytes.Repeat([]byte{5}, 1<<20)}
			for _, chunk := range chunks {
				want = append(want, chunk...)
			}
			result := make(chan error, 1)
			go func() {
				for _, chunk := range chunks {
					n, err := a.Write(chunk)
					if err != nil {
						result <- err
						return
					}
					if n != len(chunk) {
						result <- io.ErrShortWrite
						return
					}
				}
				result <- a.CloseWrite()
			}()
			got, err := io.ReadAll(b)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("read %d bytes: %v", len(got), err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if err := a.CloseWrite(); err != nil {
				t.Fatal("second CloseWrite", err)
			}
			if _, err := a.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
				t.Fatal("write after CloseWrite", err)
			}
			go func() {
				if _, err := b.Write([]byte("reply")); err != nil {
					result <- err
					return
				}
				result <- b.CloseWrite()
			}()
			got, err = io.ReadAll(a)
			if err != nil || string(got) != "reply" {
				t.Fatal("reverse", string(got), err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConnVerification(t *testing.T) {
	ca, cb := connConfigs(t, false)
	var seen int
	ca.VerifyPeer = func(key []byte) error {
		seen++
		if !bytes.Equal(key, cb.StaticKeypair.PublicKey) {
			return ErrAuthentication
		}
		clear(key)
		return nil
	}
	a, _ := connPair(t, ca, cb)
	if seen != 1 || !bytes.Equal(a.RemoteStaticPublicKey(), cb.StaticKeypair.PublicKey) {
		t.Fatal("verification copy/call count")
	}
	ca.PeerStatic = nil
	connPair(t, ca, cb)
}

func TestConnAuthenticationFailures(t *testing.T) {
	for _, kind := range []string{"pin", "callback", "psk", "prologue", "mode"} {
		t.Run(kind, func(t *testing.T) {
			ca, cb := connConfigs(t, kind == "psk")
			if ca == cb {
				copyCfg := *cb
				cb = &copyCfg
			}
			switch kind {
			case "pin":
				ca.PeerStatic = make([]byte, 32)
			case "callback":
				ca.VerifyPeer = func([]byte) error { return errors.New("untrusted") }
			case "psk":
				ca.PSK = bytes.Repeat([]byte{0x99}, 32)
			case "prologue":
				ca.Prologue = []byte("different application")
			case "mode":
				ca = &ConnConfig{PSK: make([]byte, 32)}
			}
			x, y := net.Pipe()
			defer x.Close()
			defer y.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ch := make(chan connResult, 1)
			go func() { c, err := Server(ctx, y, cb); ch <- connResult{c, err} }()
			client, err := Client(ctx, x, ca)
			if err == nil || client != nil {
				t.Fatal("untrusted connection returned")
			}
			if kind == "pin" || kind == "callback" {
				if !errors.Is(err, ErrAuthentication) {
					t.Fatal(err)
				}
			}
			server := <-ch
			if server.conn != nil {
				server.conn.Close()
				t.Fatal("untrusted server returned")
			}
			if server.err == nil {
				t.Fatal("server accepted unauthenticated peer")
			}
		})
	}
}

func TestConnInvalidConfiguration(t *testing.T) {
	for _, cfg := range []*ConnConfig{
		nil, {},
		{
			PSK: []byte{},
		},
		{
			PeerStatic: make([]byte, 32),
		},
		{
			PSK: make([]byte, 32), VerifyPeer: func([]byte) error { return nil },
		},
		{
			PSK: make([]byte, 32), HandshakeTimeout: -1,
		},
	} {
		a, b := net.Pipe()
		if c, err := Client(context.Background(), a, cfg); c != nil || err == nil {
			t.Fatal("invalid configuration accepted")
		}
		var p [1]byte
		if _, err := b.Read(p[:]); err == nil {
			t.Fatal("failed connection not closed")
		}
		b.Close()
	}
}

func TestConnHandshakeCancellation(t *testing.T) {
	for _, server := range []bool{false, true} {
		a, b := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		ch := make(chan error, 1)
		go func() {
			var err error
			cfg := &ConnConfig{PSK: make([]byte, 32)}
			if server {
				_, err = Server(ctx, a, cfg)
			} else {
				_, err = Client(ctx, a, cfg)
			}
			ch <- err
		}()
		cancel()
		select {
		case err := <-ch:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("handshake stuck on cancellation")
		}
		b.Close()
	}
	// Cancellation after construction must not affect transport I/O.
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan connResult, 1)
	cfg := &ConnConfig{PSK: make([]byte, 32)}
	go func() { c, err := Server(ctx, b, cfg); ch <- connResult{c, err} }()
	client, err := Client(ctx, a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := <-ch
	if server.err != nil {
		t.Fatal(server.err)
	}
	defer client.Close()
	defer server.conn.Close()
	cancel()
	client.SetDeadline(time.Now().Add(time.Second))
	server.conn.SetDeadline(time.Now().Add(time.Second))
	done := make(chan error, 1)
	go func() { _, err := client.Write([]byte{42}); done <- err }()
	var p [1]byte
	if _, err := io.ReadFull(server.conn, p[:]); err != nil || p[0] != 42 {
		t.Fatal("post-cancel read", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestConnHandshakeTimeoutAndLength(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	_, err := Server(context.Background(), a, &ConnConfig{PSK: make([]byte, 32), HandshakeTimeout: 10 * time.Millisecond})
	// The socket deadline and context timer can race; either is a timeout.
	var ne net.Error
	if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &ne) && ne.Timeout()) {
		t.Fatal(err)
	}
	for _, n := range []uint16{0, 31, 49, 65535} {
		a, b := net.Pipe()
		ch := make(chan error, 1)
		go func() { _, err := Server(context.Background(), a, &ConnConfig{PSK: make([]byte, 32)}); ch <- err }()
		var header [2]byte
		binary.BigEndian.PutUint16(header[:], n)
		b.Write(header[:])
		if err := <-ch; !errors.Is(err, ErrRecord) {
			t.Fatal(err)
		}
		b.Close()
	}
}

func TestConnConcurrentWritesAndClose(t *testing.T) {
	ca, cb := connConfigs(t, true)
	a, b := connPair(t, ca, cb)
	const writers, messages = 8, 20
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := range writers {
		wg.Go(func() {
			for j := range messages {
				p := bytes.Repeat([]byte{byte(i), byte(j)}, 32)
				if _, err := a.Write(p); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	seen := make(map[[2]byte]bool)
	for range writers * messages {
		var p [64]byte
		if _, err := io.ReadFull(b, p[:]); err != nil {
			t.Fatal(err)
		}
		key := [2]byte{p[0], p[1]}
		if seen[key] || !bytes.Equal(p[:], bytes.Repeat(key[:], 32)) {
			t.Fatal("interleaved/duplicate write")
		}
		seen[key] = true
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	readDone, writeDone := make(chan error, 1), make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 1)); readDone <- err }()
	go func() { _, err := a.Write(make([]byte, RecordPayloadSize*2)); writeDone <- err }()
	a.Close()
	for _, done := range []chan error{readDone, writeDone} {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("blocked operation succeeded after close")
			}
		case <-time.After(time.Second):
			t.Fatal("Close did not unblock I/O")
		}
	}
}

func TestConnWriteTimeoutIsTerminal(t *testing.T) {
	ca, cb := connConfigs(t, true)
	a, _ := connPair(t, ca, cb)
	a.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	_, first := a.Write([]byte("blocked"))
	var ne net.Error
	if !errors.As(first, &ne) || !ne.Timeout() {
		t.Fatal(first)
	}
	a.SetWriteDeadline(time.Time{})
	if _, err := a.Write([]byte("retry")); err != first {
		t.Fatal("write retried after timeout", err)
	}
	if _, err := a.Read(make([]byte, 1)); err != first {
		t.Fatal("other direction not failed", err)
	}
}

type memoryConn struct {
	bytes.Buffer
	chunk    int
	writeErr error
	closed   bool
	finalEOF bool
	discard  bool
}

func (c *memoryConn) Read(p []byte) (int, error) {
	if c.chunk > 0 {
		p = p[:min(c.chunk, len(p))]
	}
	n, err := c.Buffer.Read(p)
	if c.finalEOF && c.Len() == 0 {
		err = io.EOF
	}
	return n, err
}
func (c *memoryConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.chunk > 0 {
		p = p[:min(c.chunk, len(p))]
	}
	if c.discard {
		return len(p), nil
	}
	return c.Buffer.Write(p)
}
func (c *memoryConn) Close() error                     { c.closed = true; return nil }
func (c *memoryConn) LocalAddr() net.Addr              { return nil }
func (c *memoryConn) RemoteAddr() net.Addr             { return nil }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

func recordConn(raw net.Conn) *Conn {
	tx, _ := newCipherState(make([]byte, 32))
	rx, _ := newCipherState(make([]byte, 32))
	return &Conn{raw: raw, tx: tx, rx: rx}
}

func testRecord(t testing.TB, tx *CipherState, kind byte, data []byte) []byte {
	t.Helper()
	plain := append([]byte{kind}, data...)
	wire := make([]byte, 2, 2+len(plain)+MacBytes)
	binary.BigEndian.PutUint16(wire, uint16(len(plain)+MacBytes))
	wire, err := tx.Encrypt(wire, plain, wire[:2])
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestRecordTamperTruncateReplay(t *testing.T) {
	tx, _ := newCipherState(make([]byte, 32))
	first := testRecord(t, tx, recordData, []byte("top secret payload"))
	second := testRecord(t, tx, recordData, []byte("next payload"))
	var invalid [][]byte
	for i := range len(first) {
		invalid = append(invalid, bytes.Clone(first[:i]))
	}
	for i := range first {
		bad := bytes.Clone(first)
		bad[i] ^= 1
		invalid = append(invalid, bad)
	}
	invalid = append(invalid, second, []byte{255, 255}) // dropped/reordered first record; oversized header
	for _, wire := range invalid {
		raw := &memoryConn{chunk: 1, finalEOF: true}
		raw.Buffer.Write(wire)
		c := recordConn(raw)
		var p [100]byte
		n, err := c.Read(p[:])
		if n != 0 || err == nil || err == io.EOF || !raw.closed {
			t.Fatalf("invalid %x: n=%d err=%v", wire, n, err)
		}
		raw.Buffer.Write(first)
		if _, again := c.Read(p[:]); again != err {
			t.Fatal("failed stream recovered")
		}
		if _, again := c.Write([]byte("reply")); again != err {
			t.Fatal("other direction recovered")
		}
		c.Close()
	}
	for _, tail := range [][]byte{nil, first} {
		raw := &memoryConn{chunk: 1, finalEOF: true}
		raw.Buffer.Write(first)
		raw.Buffer.Write(tail)
		c := recordConn(raw)
		var p [100]byte
		n, err := c.Read(p[:])
		if err != nil || string(p[:n]) != "top secret payload" {
			t.Fatal(err)
		}
		if n, err = c.Read(p[:]); n != 0 || err == nil || err == io.EOF {
			t.Fatal("truncation/replay accepted", n, err)
		}
		c.Close()
	}
}

func TestRecordTypesAndEOF(t *testing.T) {
	for _, kind := range []byte{recordData, recordClose, 2, 255} {
		for _, payload := range [][]byte{nil, []byte("x")} {
			tx, _ := newCipherState(make([]byte, 32))
			raw := &memoryConn{finalEOF: true}
			raw.Buffer.Write(testRecord(t, tx, kind, payload))
			c := recordConn(raw)
			var p [10]byte
			n, err := c.Read(p[:])
			switch {
			case kind == recordData && len(payload) == 1:
				if err != nil || n != 1 || p[0] != 'x' {
					t.Fatal(n, err)
				}
			case kind == recordClose && len(payload) == 0:
				if err != io.EOF || n != 0 {
					t.Fatal(n, err)
				}
				if _, err := c.Read(p[:]); err != io.EOF {
					t.Fatal("EOF not sticky")
				}
			default:
				if !errors.Is(err, ErrRecord) || n != 0 {
					t.Fatal(n, err)
				}
			}
			c.Close()
		}
	}
}

func TestRecordPartialWritesAndAllocations(t *testing.T) {
	for _, chunk := range []int{0, 1, 7} {
		raw := &memoryConn{chunk: chunk}
		c := recordConn(raw)
		data := bytes.Repeat([]byte{42}, RecordPayloadSize+1)
		if n, err := c.Write(data); err != nil || n != len(data) {
			t.Fatal(n, err)
		}
		got := make([]byte, len(data))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
		c.Close()
	}
	raw := &memoryConn{}
	c := recordConn(raw)
	defer c.Close()
	data := make([]byte, 1024)
	got := make([]byte, len(data))
	if allocations := testing.AllocsPerRun(100, func() {
		if _, err := c.Write(data); err != nil {
			panic(err)
		}
		if _, err := io.ReadFull(c, got); err != nil {
			panic(err)
		}
	}); allocations != 0 {
		t.Fatalf("record allocations = %v", allocations)
	}
	raw.writeErr = io.ErrClosedPipe
	if _, err := c.Write(data); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if !raw.closed || c.tx.HasKey() {
		t.Fatal("write failure didn't destroy transmit state")
	}
}

func FuzzRecordReader(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 17})
	tx, _ := newCipherState(make([]byte, 32))
	f.Add(testRecord(f, tx, recordData, []byte("seed")))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 3*(maxRecordSize+2) {
			return
		}
		raw := &memoryConn{chunk: 7}
		raw.Buffer.Write(input)
		c := recordConn(raw)
		defer c.Close()
		var p [1024]byte
		// Each successful read consumes at least one byte, and plaintext cannot exceed the wire size.
		for range len(input) + 1 {
			n, err := c.Read(p[:])
			if n < 0 || n > len(p) {
				t.Fatal("invalid count")
			}
			if err != nil {
				return
			}
			if n == 0 {
				t.Fatal("no progress")
			}
		}
		t.Fatal("record input exceeded bounded output")
	})
}

func BenchmarkConnWrite(b *testing.B) {
	for _, size := range []int{64, 4096, RecordPayloadSize, 1 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c := recordConn(&memoryConn{discard: true})
			defer c.Close()
			data := make([]byte, size)
			if _, err := c.Write(data); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Write(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkConnRoundTrip(b *testing.B) {
	c := recordConn(&memoryConn{})
	defer c.Close()
	data, out := make([]byte, 4096), make([]byte, 4096)
	if _, err := c.Write(data); err != nil {
		b.Fatal(err)
	}
	if _, err := io.ReadFull(c, out); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Write(data); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(c, out); err != nil {
			b.Fatal(err)
		}
	}
}
