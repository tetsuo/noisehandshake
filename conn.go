package noise

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// RecordPayloadSize is the maximum application payload per encrypted record, in bytes.
	RecordPayloadSize      = 16 * 1024
	maxRecordSize          = RecordPayloadSize + 1 + MacBytes
	recordData        byte = 0
	recordClose       byte = 1
	handshakeConfirm  byte = 2 // accepted only during construction, never by Read
	streamPrologue         = "noise-stream/v1;records=16384;types=data,close;confirm=1;"
)

var (
	// ErrAuthentication indicates that peer identity verification or key confirmation was rejected.
	ErrAuthentication = errors.New("noise: peer authentication failed")
	// ErrRecord indicates an invalid handshake frame or transport record.
	ErrRecord = errors.New("noise: invalid transport record")
)

// ConnConfig selects XX with a local static key pair and explicit peer verification, or NNpsk0 with a shared key.
// Both endpoints must select the same mode and prologue.
// Do not mutate the configuration or its slices during construction.
//
// A connection owns separate key storage. A VerifyPeer callback shared by connections must be safe for concurrent calls.
type ConnConfig struct {
	// StaticKeypair is the local identity for XX. It is required unless PSK is set.
	StaticKeypair *KeyPair
	// PeerStatic pins a trusted 32-byte peer public key. XX requires PeerStatic, VerifyPeer, or both.
	PeerStatic []byte
	// VerifyPeer authorizes a peer public key in XX. The key has separate storage that the callback may modify.
	// If PeerStatic is also set, its check must pass first. The callback must return promptly;
	// cancellation cannot interrupt it.
	VerifyPeer func(publicKey []byte) error
	// PSK selects NNpsk0 and must be a random 32-byte shared key.
	// StaticKeypair, PeerStatic, and VerifyPeer must then be nil.
	// All holders of the PSK can impersonate each other.
	PSK []byte
	// Prologue binds the connection to application-specific bytes that must match at both endpoints.
	Prologue []byte
	// HandshakeTimeout defaults to 10 seconds; negative values are invalid.
	// An earlier context deadline takes precedence.
	// Transport deadlines must be set separately after construction.
	HandshakeTimeout time.Duration
}

// Conn is an authenticated, encrypted byte stream created by Client or Server.
// It is safe for concurrent use; do not copy it.
// All record and I/O errors, including timeouts, permanently close the connection.
// Call Close to release its buffers and keys.
type Conn struct {
	raw                     net.Conn
	tx, rx                  *CipherState
	peer, hash              []byte
	rmu, wmu                sync.Mutex
	mu                      sync.Mutex
	err                     error
	rbuf, wbuf              []byte
	pending                 []byte
	readClosed, writeClosed bool
}

var _ net.Conn = (*Conn)(nil)

// Client completes an initiator handshake over a reliable, ordered byte stream and returns an authenticated connection.
// It takes ownership of conn and closes it on failure.
// On success, deadlines are cleared and ctx no longer affects the connection.
func Client(ctx context.Context, conn net.Conn, config *ConnConfig) (*Conn, error) {
	return newConn(ctx, conn, config, true)
}

// Server completes a responder handshake and returns an authenticated connection.
// It takes ownership of conn with the same cancellation, deadline, and failure behavior as Client.
func Server(ctx context.Context, conn net.Conn, config *ConnConfig) (*Conn, error) {
	return newConn(ctx, conn, config, false)
}

func newConn(ctx context.Context, raw net.Conn, config *ConnConfig, initiator bool) (conn *Conn, err error) {
	if raw == nil {
		return nil, errors.New("noise: nil connection")
	}
	var ns *NoiseState
	defer func() {
		// Cleanup must also run if VerifyPeer panics.
		if conn == nil {
			raw.Close()
			if ns != nil {
				ns.Destroy()
			}
		}
	}()
	if ctx == nil || config == nil {
		return nil, errors.New("noise: context and authenticated configuration are required")
	}
	cfg := *config
	cfg.PeerStatic = bytes.Clone(cfg.PeerStatic)
	pattern := standardPattern("XX")
	if cfg.PSK != nil {
		if len(cfg.PSK) != KeyBytes || cfg.StaticKeypair != nil || cfg.PeerStatic != nil || cfg.VerifyPeer != nil {
			return nil, errors.New("noise: PSK mode requires only a 32-byte PSK")
		}
		pattern = standardPattern("NNpsk0")
	} else if cfg.StaticKeypair == nil || (cfg.PeerStatic == nil && cfg.VerifyPeer == nil) || (cfg.PeerStatic != nil && len(cfg.PeerStatic) != PublicKeyLength) {
		return nil, errors.New("noise: XX requires a local key pair and explicit peer verification")
	}
	if cfg.HandshakeTimeout < 0 {
		return nil, errors.New("noise: invalid handshake timeout")
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { raw.Close(); close(done) })
	// Wait for a racing cancellation so it cannot close a returned connection.
	defer func() {
		if !stop() {
			<-done
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err == nil {
			err = raw.SetDeadline(time.Time{})
		}
		if err != nil {
			conn = nil
		}
	}()

	ns, err = NewNoiseState(pattern, initiator, &Config{StaticKeypair: cfg.StaticKeypair, PSK: cfg.PSK})
	if err != nil {
		return nil, err
	}
	prologue := append([]byte(streamPrologue), cfg.Prologue...)
	if err = ns.Initialize(prologue, nil); err != nil {
		return nil, err
	}
	var wire [98]byte // largest handshake message is XX message 2: 96 + framing
	verified := false
	for i := range pattern.Messages {
		if (i%2 == 0) == initiator {
			message, e := ns.Send(nil)
			if e != nil {
				return nil, e
			}
			binary.BigEndian.PutUint16(wire[:2], uint16(len(message)))
			copy(wire[2:], message)
			if err = writeAll(raw, wire[:2+len(message)]); err != nil {
				return nil, err
			}
		} else {
			if _, err = io.ReadFull(raw, wire[:2]); err != nil {
				return nil, err
			}
			n := int(binary.BigEndian.Uint16(wire[:2]))
			want := [...]int{32, 96, 64}
			if pattern.Name == "NNpsk0" {
				want = [3]int{48, 48}
			}
			if n != want[i] {
				return nil, fmt.Errorf("%w: invalid handshake length", ErrRecord)
			}
			if _, err = io.ReadFull(raw, wire[2:2+n]); err != nil {
				return nil, err
			}
			if _, err = ns.Recv(wire[2 : 2+n]); err != nil {
				return nil, err
			}
			// The initiator must authorize the responder before sending its own static identity.
			if pattern.Name == "XX" && !verified && ns.rs != nil {
				if cfg.PeerStatic != nil && subtle.ConstantTimeCompare(cfg.PeerStatic, ns.rs) != 1 {
					return nil, ErrAuthentication
				}
				if cfg.VerifyPeer != nil {
					if e := cfg.VerifyPeer(ns.RemoteStaticPublicKey()); e != nil {
						return nil, fmt.Errorf("%w: %w", ErrAuthentication, e)
					}
				}
				verified = true
			}
		}
	}
	if !ns.IsComplete() || (pattern.Name == "XX" && !verified) {
		return nil, ErrAuthentication
	}
	// Key confirmation prevents a replayed NNpsk0 opener from authenticating a new connection.
	if err = confirmKeys(raw, ns.Tx(), ns.Rx(), initiator); err != nil {
		return nil, err
	}
	return &Conn{raw: raw, tx: ns.Tx(), rx: ns.Rx(), peer: ns.RemoteStaticPublicKey(), hash: ns.Hash()}, nil
}

// Each direction uses nonce zero for confirmation; application records start at nonce one.
// Both confirmations must succeed before application I/O starts.
func confirmKeys(raw net.Conn, tx, rx *CipherState, initiator bool) error {
	var wire [2 + 1 + MacBytes]byte
	for step := range 2 {
		if (step == 0) == initiator {
			binary.BigEndian.PutUint16(wire[:2], 1+MacBytes)
			wire[2] = handshakeConfirm
			ct, err := tx.Encrypt(wire[2:2], wire[2:3], wire[:2])
			if err != nil {
				return err
			}
			if err := writeAll(raw, wire[:2+len(ct)]); err != nil {
				return err
			}
		} else {
			if _, err := io.ReadFull(raw, wire[:2]); err != nil {
				return err
			}
			if binary.BigEndian.Uint16(wire[:2]) != 1+MacBytes {
				return ErrRecord
			}
			if _, err := io.ReadFull(raw, wire[2:]); err != nil {
				return err
			}
			plain, err := rx.Decrypt(wire[2:2], wire[2:], wire[:2])
			if err != nil {
				return err
			}
			if len(plain) != 1 || plain[0] != handshakeConfirm {
				return ErrAuthentication
			}
		}
	}
	return nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (c *Conn) terminal() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *Conn) fail(err error) error {
	c.mu.Lock()
	if c.err != nil {
		err = c.err
		c.mu.Unlock()
		return err
	}
	c.err = err
	c.mu.Unlock()
	c.raw.Close() // unblock the other direction; never acquire its I/O lock here
	return err
}

// Read returns only authenticated plaintext. It returns io.EOF after an authenticated close record.
// A carrier EOF without that record is io.ErrUnexpectedEOF. All other read errors permanently close the connection.
func (c *Conn) Read(p []byte) (n int, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	defer func() {
		if err != nil && err != io.EOF {
			c.rx.Clear()
			clear(c.rbuf)
			c.pending = nil
		}
	}()
	if err = c.terminal(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.readClosed {
		return 0, io.EOF
	}
	if len(c.pending) == 0 {
		if c.rbuf == nil {
			c.rbuf = make([]byte, 2+maxRecordSize)
		}
		if _, err = io.ReadFull(c.raw, c.rbuf[:2]); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, c.fail(err)
		}
		size := int(binary.BigEndian.Uint16(c.rbuf[:2]))
		if size < 1+MacBytes || size > maxRecordSize {
			return 0, c.fail(ErrRecord)
		}
		if _, err = io.ReadFull(c.raw, c.rbuf[2:2+size]); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, c.fail(err)
		}
		plain, e := c.rx.Decrypt(c.rbuf[2:2], c.rbuf[2:2+size], c.rbuf[:2])
		if e != nil {
			return 0, c.fail(e)
		}
		switch plain[0] {
		case recordData:
			if len(plain) == 1 {
				return 0, c.fail(ErrRecord)
			}
			c.pending = plain[1:]
		case recordClose:
			if len(plain) != 1 {
				return 0, c.fail(ErrRecord)
			}
			c.readClosed = true
			c.rx.Clear()
			clear(c.rbuf)
			return 0, io.EOF
		default:
			return 0, c.fail(ErrRecord)
		}
	}
	n = copy(p, c.pending)
	clear(c.pending[:n])
	c.pending = c.pending[n:]
	return n, nil
}

// Write sends p in records of at most RecordPayloadSize bytes. An empty write emits no record.
// On error, n counts only plaintext in fully written records; the connection is unusable, including after a timeout.
func (c *Conn) Write(p []byte) (n int, err error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err = c.terminal(); err != nil {
		return 0, err
	}
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	for len(p) > 0 {
		size := min(len(p), RecordPayloadSize)
		if err = c.writeRecord(recordData, p[:size]); err != nil {
			return n, err
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

// The caller must hold wmu. Encryption consumes a nonce before network I/O, so failed writes cannot be retried.
func (c *Conn) writeRecord(kind byte, p []byte) error {
	if c.wbuf == nil {
		c.wbuf = make([]byte, 2+maxRecordSize)
	}
	binary.BigEndian.PutUint16(c.wbuf[:2], uint16(1+len(p)+MacBytes))
	c.wbuf[2] = kind
	copy(c.wbuf[3:], p)
	ct, err := c.tx.Encrypt(c.wbuf[2:2], c.wbuf[2:3+len(p)], c.wbuf[:2])
	if err == nil {
		err = writeAll(c.raw, c.wbuf[:2+len(ct)])
	}
	if err != nil {
		c.tx.Clear()
		clear(c.wbuf)
		return c.fail(err)
	}
	return nil
}

// CloseWrite sends an authenticated end-of-stream marker and leaves the read direction open.
// It can block like Write; set a write deadline. Repeated calls send no further records.
func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.terminal(); err != nil {
		return err
	}
	if c.writeClosed {
		return nil
	}
	if err := c.writeRecord(recordClose, nil); err != nil {
		return err
	}
	c.writeClosed = true
	c.tx.Clear()
	clear(c.wbuf)
	return nil
}

// Close closes the underlying connection, unblocks I/O, and discards keys and buffers.
// It sends no close record. Use CloseWrite first when the peer requires authenticated EOF.
func (c *Conn) Close() error {
	c.fail(net.ErrClosed)
	c.rmu.Lock()
	c.rx.Clear()
	clear(c.rbuf)
	c.rbuf, c.pending = nil, nil
	c.rmu.Unlock()
	c.wmu.Lock()
	c.tx.Clear()
	clear(c.wbuf)
	c.wbuf = nil
	c.wmu.Unlock()
	return nil
}

// LocalAddr returns the underlying connection's local address.
func (c *Conn) LocalAddr() net.Addr {
	return c.raw.LocalAddr()
}

// RemoteAddr returns the underlying connection's remote address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.raw.RemoteAddr()
}

// SetDeadline sets the underlying connection's read and write deadlines.
// An I/O timeout permanently closes the connection.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}

// SetReadDeadline sets the underlying connection's read deadline.
// A read timeout permanently closes the connection.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

// SetWriteDeadline sets the underlying connection's write deadline.
// A write timeout permanently closes the connection.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}

// RemoteStaticPublicKey returns a separate slice containing the verified peer key, or nil in PSK mode.
func (c *Conn) RemoteStaticPublicKey() []byte {
	return bytes.Clone(c.peer)
}

// HandshakeHash returns a separate slice containing the 64-byte Noise handshake hash for channel binding.
// The hash excludes transport-key confirmations and application records.
func (c *Conn) HandshakeHash() []byte {
	return bytes.Clone(c.hash)
}
