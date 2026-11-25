// The reference peer uses public test credentials and must not be deployed as a service.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"git.onurgunduz.com/noise/interop/reference"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	vectors := flag.Bool("vectors", false, "emit deterministic v1 wire vectors")
	fault := flag.String("fault", "", "test fault: bad-tag, replay-confirm, truncate")
	address := flag.String("addr", "", "test listener's loopback address")
	mode := flag.String("mode", "XX", "XX or NNpsk0")
	profile := flag.String("profile", "noise", "noise or muxer")
	initiator := flag.Bool("initiator", false, "act as handshake initiator")
	application := flag.String("application", reference.Application, "application prologue")
	flag.Parse()
	if *vectors {
		v, err := reference.Vectors()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("reference peer only connects to loopback IP literals")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", *address)
	if err != nil {
		return err
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return err
	}
	s, err := reference.Connect(raw, *mode, *profile, *application, *initiator)
	if err != nil {
		return err
	}
	if err := reference.ServeScenario(s, *profile, *fault); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Hash string `json:"hash"`
	}{hex.EncodeToString(s.Hash)})
}
