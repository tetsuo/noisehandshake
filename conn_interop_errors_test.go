//go:build interop

package noise_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"git.onurgunduz.com/noise"
)

func TestReferenceHostileRecords(t *testing.T) {
	for _, mode := range []string{"XX", "NNpsk0"} {
		for _, initiator := range []bool{false, true} {
			for _, fault := range []string{"bad-tag", "replay-confirm", "truncate"} {
				t.Run(fmt.Sprintf("%s/%v/%s", mode, initiator, fault), func(t *testing.T) {
					raw, wait := referencePeer(t, mode, "noise", initiator, "-fault", fault)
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
					if _, err := c.Write(interopData(2*16384+3, 17)); err != nil {
						t.Fatal(err)
					}
					if err := c.CloseWrite(); err != nil {
						t.Fatal(err)
					}
					if fault == "truncate" {
						p := make([]byte, 2*16384+3)
						if _, err := io.ReadFull(c, p); err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(p, interopData(len(p), 93)) {
							t.Fatal("valid prefix changed")
						}
					}
					n, first := c.Read(make([]byte, 32))
					if n != 0 || first == nil || first == io.EOF {
						t.Fatal("hostile record released plaintext or clean EOF", n, first)
					}
					if fault == "truncate" && !errors.Is(first, io.ErrUnexpectedEOF) {
						t.Fatal(first)
					}
					if _, err := c.Read(make([]byte, 1)); err != first {
						t.Fatal("failed stream recovered", err)
					}
					if peer := wait(); peer.Err != nil {
						t.Fatal(peer.Err)
					}
				})
			}
		}
	}
}
