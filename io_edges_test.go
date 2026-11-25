package noise

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type writeFuncConn struct {
	memoryConn
	write func([]byte) (int, error)
}

func (c *writeFuncConn) Write(p []byte) (int, error) {
	return c.write(p)
}

func TestBrokenWritersAndPartialRecordFailure(t *testing.T) {
	for _, count := range []int{0, -1, maxRecordSize + 100} {
		raw := &writeFuncConn{write: func([]byte) (int, error) { return count, nil }}
		c := recordConn(raw)
		if n, err := c.Write([]byte("secret")); n != 0 || !errors.Is(err, io.ErrShortWrite) {
			t.Fatal(n, err)
		}
		if !raw.closed || c.tx.HasKey() {
			t.Fatal("broken writer did not close transport")
		}
		c.Close()
	}
	remaining := 2 + maxRecordSize + 5 // one full record, then a partial second record
	raw := &writeFuncConn{write: func(p []byte) (int, error) {
		n := min(len(p), remaining)
		remaining -= n
		if n < len(p) {
			return n, io.ErrClosedPipe
		}
		return n, nil
	}}
	c := recordConn(raw)
	defer c.Close()
	if n, err := c.Write(make([]byte, 2*RecordPayloadSize)); n != RecordPayloadSize || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(n, err)
	}
	if n, err := c.Write([]byte("retry")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(n, err)
	}
	if err := c.CloseWrite(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}

	closeFailure := recordConn(&memoryConn{writeErr: io.ErrClosedPipe})
	defer closeFailure.Close()
	if err := closeFailure.CloseWrite(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestConnReadTimeoutAndAddressForwarding(t *testing.T) {
	ca, cb := connConfigs(t, true)
	a, _ := connPair(t, ca, cb)
	if a.LocalAddr() == nil || a.RemoteAddr() == nil {
		t.Fatal("missing address")
	}
	if n, err := a.Read(nil); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	a.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	_, first := a.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(first, &ne) || !ne.Timeout() {
		t.Fatal(first)
	}
	a.SetReadDeadline(time.Time{})
	if _, err := a.Read(make([]byte, 1)); err != first {
		t.Fatal("read retried after timeout")
	}
}

func TestCancellationDuringHandshake(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan error, 1)
	go func() {
		_, err := Client(ctx, a, &ConnConfig{PSK: make([]byte, 32)})
		ch <- err
	}()
	b.SetReadDeadline(time.Now().Add(time.Second))
	// Drain the first handshake message, leaving Client blocked awaiting reply.
	if _, err := io.ReadFull(b, make([]byte, 50)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-ch:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("mid-handshake cancellation blocked")
	}
}

func TestCipherKeyCopyAndDestruction(t *testing.T) {
	if _, err := newCipherState(make([]byte, 31)); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatal(err)
	}
	cs, _ := newCipherState(make([]byte, 32))
	key := cs.Key()
	key[0] = 1
	if cs.Key()[0] != 0 {
		t.Fatal("key getter aliases state")
	}
	cs.Clear()
	if cs.Key() != nil {
		t.Fatal("cleared key returned")
	}
}
