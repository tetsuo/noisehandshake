# Security properties

This package implements Noise handshakes and an authenticated stream protocol. Correctness and interoperability are checked through [automated tests](README.md#testing), [known-answer vectors](testdata/README.md), and a [reference peer](interop/README.md).

Use a maintained Go toolchain and check dependency security advisories for the version being deployed.

## Peer authentication

`Client` and `Server` support two authentication modes:

- **XX:** Uses a local static key pair and a peer key pin, a verifier, or both. The initiator verifies the responder before revealing its own static identity. The responder verifies the initiator before confirming the connection.
- **NNpsk0:** Uses a random 32-byte pre-shared key (PSK). Anyone with the PSK can impersonate another member of the group, so this mode does not authenticate individual peers.

Applications are responsible for distributing public keys and PSKs through a trusted channel, protecting private keys and PSKs, and deciding when to rotate or revoke them. A verifier that accepts every key provides no assurance of peer identity. Always generate PSKs using a cryptographically secure random source rather than passwords or predictable values.

Both endpoints must use the same application prologue. The connection adds a fixed protocol prefix to bind the handshake to the stream format.

After the Noise handshake, both endpoints confirm that they hold the fresh transport keys. Replaying a recorded NNpsk0 opening message is therefore not enough to establish an authenticated stream. See [PROTOCOL.md](PROTOCOL.md) for details of the exchange.

## Integrity and completion

Each record authenticates its length prefix, type, and payload. Each direction uses a separate key and implicit message counter. Plaintext is only returned after the entire record has been authenticated.

Invalid records, authentication failures, errors on the underlying connection, and I/O timeouts permanently close the connection.

`CloseWrite` sends an authenticated end-of-stream marker. Reaching EOF on the underlying connection without this marker returns `io.ErrUnexpectedEOF`, even at a record boundary. Since earlier authenticated records may already have been delivered, applications must check that the stream ends successfully. `Close` aborts the connection without sending the marker.

A successful write does not mean the remote application has received or processed the data. Applications that need acknowledgments, transaction completion, or protection against duplicate requests must implement these at the application level.

## Low-level API

`NoiseState` handles the Noise handshake, not application authorization or stream framing. The NN pattern provides no peer authentication. When a pattern exchanges static keys, applications must verify those keys against trusted identities.

Handshake payload protection depends on the pattern and handshake step. In particular, the first payload in both XX and NN is sent in plaintext.

`NoiseState` accepts only supported standard patterns and checks key lengths and the consistency of key pairs. Handshake size limits account for both keys and authentication tags. Errors while processing a handshake destroy the state and prevent access to transport keys. Invalid lifecycle calls return an error without advancing the handshake.

`CipherState` enforces the Noise message size limit and rejects the reserved nonce `2^64-1`. Failed decryptions leave the nonce unchanged. There is no automatic rekeying or session resumption, so a new handshake must be established before the nonce is exhausted.

A zero-value cipher passes bytes through unchanged, as required for unkeyed handshake messages. Only use transport keys after a successful and authorized handshake.

`Clear` and `Destroy` permanently disable their respective states. States must not be copied or accessed concurrently.

## Resources and key storage

Each connection uses two reusable record buffers of 16,403 bytes, allocated on first use. Incoming record lengths cannot cause these buffers to grow, and large writes are processed in bounded chunks.

These limits apply to individual connections, not to the total number of connections or memory allocated by the application. Applications should enforce connection limits, transport deadlines, per-peer quotas, and application message size limits.

The default handshake timeout is 10 seconds, or less if the context has an earlier deadline. Peer verifiers must return promptly, as context cancellation cannot interrupt application code.

Configuration keys are kept in separate internal storage. When a connection is closed or a state is destroyed, the secrets it owns are cleared on a best-effort basis. Go, its compiler, and cryptographic implementations may retain copies of key material, so complete memory erasure cannot be guaranteed.

`CipherState.Key` exposes sensitive key material. The caller is responsible for protecting it.

## Limits

The protocol does not hide record lengths, timing, or the addresses of the underlying connection endpoints. It provides no padding, anonymity, compression, negotiation, or early application data.

Peer authentication does not prevent a trusted peer from sending excessive traffic or malformed application payloads.
