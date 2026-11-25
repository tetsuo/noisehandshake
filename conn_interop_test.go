//go:build interop

package noise_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"git.onurgunduz.com/noise"
)

func TestReferenceStreamInterop(t *testing.T) {
	for _, mode := range []string{"XX", "NNpsk0"} {
		for _, initiator := range []bool{false, true} {
			for _, fragment := range []int{0, 7} {
				t.Run(fmt.Sprintf("%s/initiator=%v/fragment=%d", mode, initiator, fragment), func(t *testing.T) {
					raw, wait := referencePeer(t, mode, "noise", initiator)
					if fragment > 0 {
						raw = fragmentedConn{raw, fragment}
					}
					cfg := interopConfig(t, mode, initiator)
					var c *noise.Conn
					var err error
					if initiator {
						c, err = noise.Client(context.Background(), raw, cfg)
					} else {
						c, err = noise.Server(context.Background(), raw, cfg)
					}
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
						t.Fatal(err)
					}
					data := interopData(2*16384+3, 17)
					for _, p := range [][]byte{nil, data[:1], data[1:16384], data[16384:]} {
						if n, err := c.Write(p); err != nil || n != len(p) {
							t.Fatal(n, err)
						}
					}
					if err := c.CloseWrite(); err != nil {
						t.Fatal(err)
					}
					got, err := io.ReadAll(io.LimitReader(c, int64(len(data)+1)))
					if err != nil || !bytes.Equal(got, interopData(len(data), 93)) {
						t.Fatalf("reply length=%d: %v", len(got), err)
					}
					if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
						t.Fatal("missing authenticated EOF", n, err)
					}
					peer := wait()
					if peer.Err != nil {
						t.Fatal(peer.Err)
					}
					if !bytes.Equal(c.HandshakeHash(), peer.Hash) {
						t.Fatal("independent handshake hashes differ")
					}
				})
			}
		}
	}
}

func TestReferenceAuthenticationFailures(t *testing.T) {
	for _, kind := range []string{"pin", "psk", "prologue"} {
		for _, initiator := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/initiator=%v", kind, initiator), func(t *testing.T) {
				mode := "XX"
				if kind == "psk" {
					mode = "NNpsk0"
				}
				raw, wait := referencePeer(t, mode, "noise", initiator)
				cfg := interopConfig(t, mode, initiator)
				switch kind {
				case "pin":
					cfg.PeerStatic = make([]byte, 32)
				case "psk":
					cfg.PSK = make([]byte, 32)
				case "prologue":
					cfg.Prologue = []byte("different protocol")
				}
				var c *noise.Conn
				var err error
				if initiator {
					c, err = noise.Client(context.Background(), raw, cfg)
				} else {
					c, err = noise.Server(context.Background(), raw, cfg)
				}
				if c != nil {
					c.Close()
					t.Fatal("untrusted connection returned")
				}
				if err == nil {
					t.Fatal("missing authentication error")
				}
				if peer := wait(); peer.Err == nil {
					t.Fatal("reference peer accepted rejected handshake")
				}
			})
		}
	}
}
