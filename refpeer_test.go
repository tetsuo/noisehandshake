//go:build interop

package noise_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"git.onurgunduz.com/noise"
)

const interopApplication = "full-wire-interop/v1"

type peerResult struct {
	Hash []byte
	Err  error
}

// The reference peer must be built separately so the two endpoints cannot share protocol code.
func referencePeer(t *testing.T, mode, profile string, initiator bool, options ...string) (net.Conn, func() peerResult) {
	t.Helper()
	binary := os.Getenv("NOISE_REFERENCE_PEER")
	if binary == "" || !filepath.IsAbs(binary) {
		t.Fatal("NOISE_REFERENCE_PEER must name the absolute path of the independently built reference peer")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	args := []string{"-addr", ln.Addr().String(), "-mode", mode, "-profile", profile, fmt.Sprintf("-initiator=%v", !initiator)}
	args = append(args, options...)
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	raw, err := ln.Accept()
	if err != nil {
		cancel()
		<-done
		t.Fatalf("accept: %v; peer: %v %s", err, waitErr, stderr.String())
	}
	t.Cleanup(func() { raw.Close() })
	return raw, func() peerResult {
		<-done
		if waitErr != nil {
			return peerResult{Err: fmt.Errorf("reference peer: %w: %s", waitErr, stderr.String())}
		}
		var result struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			return peerResult{Err: err}
		}
		hash, err := hex.DecodeString(result.Hash)
		if err == nil && len(hash) != 64 {
			err = fmt.Errorf("reference returned invalid handshake hash")
		}
		return peerResult{Hash: hash, Err: err}
	}
}

func interopConfig(t *testing.T, mode string, initiator bool) *noise.ConnConfig {
	t.Helper()
	cfg := &noise.ConnConfig{Prologue: []byte(interopApplication)}
	if mode == "NNpsk0" {
		cfg.PSK = bytes.Repeat([]byte{0x42}, 32)
		return cfg
	}
	role := 1
	if initiator {
		role = 0
	}
	local, err := noise.DefaultCurve.GenerateKeyPair(bytes.Repeat([]byte{byte(0x11 + role)}, 32))
	if err != nil {
		t.Fatal(err)
	}
	remote, err := noise.DefaultCurve.GenerateKeyPair(bytes.Repeat([]byte{byte(0x11 + 1 - role)}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg.StaticKeypair, cfg.PeerStatic = local, remote.PublicKey
	return cfg
}

func interopData(n, seed int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*31 + seed)
	}
	return p
}

type fragmentedConn struct {
	net.Conn
	fragment int
}

func (c fragmentedConn) Read(p []byte) (int, error) {
	return c.Conn.Read(p[:min(len(p), c.fragment)])
}

func (c fragmentedConn) Write(p []byte) (int, error) {
	return c.Conn.Write(p[:min(len(p), c.fragment)])
}
