package noise_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"git.onurgunduz.com/noise"
)

func Example() {
	// Provision the same random key to both endpoints through a trusted channel.
	psk := make([]byte, noise.KeyBytes)
	if _, err := rand.Read(psk); err != nil {
		log.Fatal(err)
	}
	defer clear(psk)
	config := &noise.ConnConfig{PSK: psk, Prologue: []byte("example/v1")}

	rawClient, rawServer := net.Pipe()
	defer rawClient.Close()
	defer rawServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		server, err := noise.Server(ctx, rawServer, config)
		if err != nil {
			done <- err
			return
		}
		defer server.Close()
		if err = server.SetWriteDeadline(time.Now().Add(5 * time.Second)); err == nil {
			_, err = server.Write([]byte("hello"))
		}
		if err == nil {
			err = server.CloseWrite()
		}
		done <- err
	}()

	client, err := noise.Client(ctx, rawClient, config)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		log.Fatal(err)
	}
	message, err := io.ReadAll(client)
	if err != nil {
		log.Fatal(err)
	}
	if err := <-done; err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(message))

	// Output: hello
}

func ExampleNewNoiseState() {
	// Persistent identities and trusted peer keys must be provisioned before the handshake.
	initiatorKey, err := noise.DefaultCurve.GenerateKeyPair(nil)
	if err != nil {
		log.Fatal(err)
	}
	defer clear(initiatorKey.SecretKey)
	responderKey, err := noise.DefaultCurve.GenerateKeyPair(nil)
	if err != nil {
		log.Fatal(err)
	}
	defer clear(responderKey.SecretKey)

	initiator, err := noise.NewNoiseState(noise.PatternXX, true, &noise.Config{StaticKeypair: initiatorKey})
	if err != nil {
		log.Fatal(err)
	}
	defer initiator.Destroy()
	responder, err := noise.NewNoiseState(noise.PatternXX, false, &noise.Config{StaticKeypair: responderKey})
	if err != nil {
		log.Fatal(err)
	}
	defer responder.Destroy()

	prologue := []byte("example/v1")
	if err := initiator.Initialize(prologue, nil); err != nil {
		log.Fatal(err)
	}
	if err := responder.Initialize(prologue, nil); err != nil {
		log.Fatal(err)
	}

	message, err := initiator.Send(nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := responder.Recv(message); err != nil {
		log.Fatal(err)
	}
	message, err = responder.Send(nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := initiator.Recv(message); err != nil {
		log.Fatal(err)
	}
	// Authorize the responder before disclosing the initiator's static identity.
	if !bytes.Equal(initiator.RemoteStaticPublicKey(), responderKey.PublicKey) {
		log.Fatal("untrusted responder")
	}
	message, err = initiator.Send(nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := responder.Recv(message); err != nil {
		log.Fatal(err)
	}
	if !bytes.Equal(responder.RemoteStaticPublicKey(), initiatorKey.PublicKey) {
		log.Fatal("untrusted initiator")
	}
	if !initiator.IsComplete() || !responder.IsComplete() {
		log.Fatal("incomplete handshake")
	}

	ciphertext, err := initiator.Tx().Encrypt(nil, []byte("hello"), nil)
	if err != nil {
		log.Fatal(err)
	}
	plaintext, err := responder.Rx().Decrypt(nil, ciphertext, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(plaintext))

	// Output: hello
}
