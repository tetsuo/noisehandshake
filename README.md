# noise

Go implementation of the [Noise Protocol Framework](https://noiseprotocol.org/noise.html) using X25519, ChaCha20-Poly1305, and BLAKE2b-512. The package provides an authenticated `net.Conn` and a message-oriented handshake API.

```sh
go get git.onurgunduz.com/noise
```

## Authenticated connections

`Client` and `Server` wrap an established, reliable byte stream such as a TCP connection. Both complete the handshake and peer verification before returning. They own the underlying connection and close it on failure.

For static key authentication, use a persistent local key pair and a peer public key obtained through a trusted channel:

```go
config := &noise.ConnConfig{
    StaticKeypair: localKeypair,
    PeerStatic:    trustedPeerPublicKey,
    Prologue:      []byte("my-application/v1"),
}

conn, err := noise.Client(ctx, rawConn, config)
if err != nil {
    return err
}
defer conn.Close()

if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
    return err
}
if _, err := conn.Write([]byte("hello")); err != nil {
    return err
}
return conn.CloseWrite()
```

Use `noise.Server` on the other endpoint with its own local key pair and the client's trusted public key. `VerifyPeer` can authorize keys through a trust store instead of a single `PeerStatic` pin. When both checks are configured, both must succeed.

Alternatively, set `PSK` to the same cryptographically random 32-byte key at both endpoints, with `StaticKeypair`, `PeerStatic`, and `VerifyPeer` left nil. Generate the key with `crypto/rand` and distribute it securely. This mode authenticates membership in the group holding the key; it does not distinguish individual peers. A password is not a suitable PSK.

The endpoints must use the same authentication mode and prologue. Static key mode uses XX; PSK mode uses NNpsk0. Both exchange encrypted key confirmations before returning a connection. There is no mode negotiation.

### I/O and lifecycle

- `Conn` is safe for concurrent use. Writes are split into records containing at most 16 KiB of application data. Read and write buffers are bounded and reused.
- It is a byte stream. Applications must define their own message boundaries.
- Handshakes default to a 10-second timeout, bounded by an earlier context deadline. Successful construction clears deadlines and detaches the connection from the handshake context. Set transport deadlines separately.
- Any record or I/O error, including a timeout, permanently closes the connection. Reconnect after failure; do not retry operations on that connection.
- `Read` returns `io.EOF` only after an authenticated close record. A carrier EOF without that record is `io.ErrUnexpectedEOF`, even between records.
- `CloseWrite` sends authenticated EOF and leaves reading available. It can block, so set a write deadline. `Close` closes the underlying connection and releases keys and buffers without sending a close record.

The [wire protocol](PROTOCOL.md) specifies framing, key confirmation, and shutdown. See [example_test.go](example_test.go) for complete examples and [SECURITY.md](SECURITY.md) for security properties and application responsibilities.

## Low-level handshakes

`NewNoiseState` supports these standard patterns:

| Pattern | Messages | Authentication material |
|---|---:|---|
| NN | 2 | None; vulnerable to active interception |
| NNpsk0 | 2 | Shared 32-byte PSK |
| XX | 3 | Exchanged static public keys that the application must authorize |
| XXpsk0 | 3 | Static public keys and a shared 32-byte PSK |
| IK | 2 | Initiator knows the responder's static public key before the handshake |
| XK | 3 | Initiator knows the responder's static public key before the handshake |

Create one state per endpoint and call `Initialize` once with matching prologues. An IK or XK initiator must pass the trusted responder key as `remoteStatic`; all other roles and patterns require nil. Alternate `Send` and `Recv`, starting with the initiator. Check every error and verify `IsComplete` before using `Tx` or `Rx`.

Static key exchange alone does not establish trust. Authorize the remote key against a trusted identity. For XX, the initiator can verify the responder after message 2, before sending its own static identity. Handshake payload protection varies by pattern and step; keep application secrets out of handshake payloads.

Message-processing failures permanently destroy the state. Invalid call order and repeated initialization return errors without advancing it. Call `Destroy` when abandoning a handshake or when finished with its transport keys; it also disables the `Tx` and `Rx` states.

`NoiseState` and `CipherState` must not be copied or used concurrently. Sending and receiving cipher states are independent. `Encrypt(dst, plaintext, ad)` and `Decrypt(dst, ciphertext, ad)` append to `dst` for buffer reuse. The maximum message size is 65535 bytes, including authentication tags and handshake keys. Keyed transport plaintext is limited to 65519 bytes.

The zero-value `CipherState` passes bytes through for unkeyed handshake messages. Only use cipher states from a completed, authorized handshake for transport. `Clear` permanently disables a cipher. Nonce exhaustion returns an error. A failed low-level decryption leaves the nonce unchanged; the caller must decide how to handle transport failure.

## Keys

`DefaultCurve.GenerateKeyPair(nil)` generates an X25519 key pair with `crypto/rand`. Pass a securely stored 32-byte private key to reconstruct a persistent identity. Check the returned error. Configured key pairs must have matching public and private components.

`NewNoiseState` owns separate copies of key material and does not modify the configuration. PSK patterns require a 32-byte `Config.PSK`; other patterns require nil. A missing static key pair is generated for patterns that require one. Supply a persistent key pair when the key represents a long-term identity.

## Testing

Run from the module directory.

```sh
go mod tidy -diff
go mod verify
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz '^FuzzHandshake$' -fuzztime=30s .
go test -run '^$' -fuzz '^FuzzRecordReader$' -fuzztime=30s .
go test -run '^$' -bench . -benchmem -benchtime=300ms -cpu=1 .
```

- Tests cover all six patterns, external known-answer vectors, framed transcripts, authentication failures, malformed input, nonce and size limits, cancellation, concurrent I/O, authenticated EOF, and steady-state allocation counts. [Test data documentation](testdata/README.md) records fixture provenance and regeneration commands.
- The separate [interoperability module](interop/README.md) checks the public constructors over TCP against a reference implementation.

## License

Licensed under the [MIT License](LICENSE).
