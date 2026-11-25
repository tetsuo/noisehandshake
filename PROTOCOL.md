# Authenticated stream wire protocol, version 1

This specifies `noise.Client` / `noise.Server`, not arbitrary Noise transports. Version 1 is frozen by `testdata/wire-v1.json` and live interoperability tests. Changes to wire semantics require a new domain/version and explicit configuration; there is no negotiation or plaintext fallback.

## Carrier, roles, and authentication

Use a reliable, ordered, full-duplex byte stream, such as TCP. Datagram transports are not supported. Initiator/responder roles are explicitly configured; they do not depend on which party dialed the carrier socket.

Exactly one mode must be configured at both endpoints:

| Mode | Noise protocol name | Required authorization |
|---|---|---|
| Key-pinned | `Noise_XX_25519_ChaChaPoly_BLAKE2b` | Local static keypair plus trusted remote key pin/verifier |
| Shared key | `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2b` | Same securely provisioned random 32-byte PSK |

The primitives are X25519, ChaCha20-Poly1305, and BLAKE2b-512 as defined by Noise revision 34. PSKs authenticate group membership, not individual identities, and are not passwords. Every handshake generates fresh CSPRNG ephemeral keys.

For XX, the initiator authorizes the responder after message 2 and before revealing its static key in message 3. The responder authorizes the initiator after message 3, before confirming session establishment. Unknown keys fail; merely receiving a static key is not an authorization decision.

## Domain binding

The Noise prologue is this exact ASCII prefix followed immediately by the application's opaque prologue bytes (which may be empty):

```
noise-stream/v1;records=16384;types=data,close;confirm=1;
```

No terminator, length prefix, or newline is added. Both endpoints must use identical prologue bytes; the prologue is not negotiated.

## Standard handshake framing

Each Noise handshake message has a two-byte unsigned **big-endian** byte length:

```
uint16_be(body_length) || Noise_handshake_message
```

No application payload is permitted. Exact lengths and direction are:

| Step | Direction | XX body length | NNpsk0 body length |
|---|---|---:|---:|
| 1 | initiator -> responder | 32 | 48 |
| 2 | responder -> initiator | 96 | 48 |
| 3 | initiator -> responder | 64 | - |

Reject any unexpected length or message direction; do not allocate according to an arbitrary received length. These prefixes are framing outside Noise's handshake message, not additional Noise handshake associated data.

At completion, Noise Split yields `k1` (initiator -> responder) and `k2` (responder -> initiator). Each direction has its own cipher state and counter. The 64-byte channel-binding hash is the standard final Noise handshake hash; it does not include the following transport confirmations.

## Mutual fresh-key confirmation

A completed standard handshake is not yet an established stream. The initiator sends one encrypted confirmation, then the responder sends one encrypted confirmation. The responder must first authenticate the initiator's confirmation.

Each is the transport record described below, with plaintext consisting solely of byte `0x02`. Its ciphertext length is exactly 17, so its length header is `00 11` and total wire size is 19 bytes. Both directions use nonce **zero** for this confirmation. Application records therefore begin at nonce **one**.

Both endpoints must authenticate the received confirmation and successfully send their own before exposing application I/O. Never accept application data, close records, or nonempty confirmation payloads in this phase. A captured NNpsk0 opener alone cannot authenticate a new connection: it cannot confirm the fresh responder's transport keys. Confirmation is not an application request acknowledgment or a guarantee of future delivery.

## Application records

```
uint16_be(ciphertext_length) || ciphertext || 16-byte Poly1305 tag
```

`ciphertext_length` includes the tag but excludes the two-byte prefix. The exact two prefix bytes are the AEAD associated data. No other AD is appended. The cipher nonce is Noise's 12-byte ChaChaPoly encoding: four zero bytes followed by the implicit unsigned 64-bit counter in **little-endian** order. It is not transmitted. Never reuse a key/nonce pair or reset the counter during a session.

Plaintext begins with a one-byte type:

| Type | Meaning | Remaining plaintext | Ciphertext length |
|---|---|---|---:|
| `0x00` | Application data | 1..16384 bytes | 18..16401 |
| `0x01` | Directional end of stream | Empty | 17 |
| `0x02` | Confirmation | Empty, construction phase only | 17 |
| Other | Invalid | - | - |

After construction, reject `0x02` as well as all other unknown types. Empty data records and close records with payload are invalid. An empty application Write emits no record and consumes no nonce. Large writes are split into data records; write boundaries are not application-message boundaries and need not be retained by another implementation. Shorter records and different legal chunking are allowed. No padding or compression is defined.

Counters advance once per successful encryption/decryption, including close records. Nonce `2^64-1` is reserved by Noise and must not be used. At exhaustion, abort; there is no automatic rekey, counter reset, or session resumption.

A receiver releases plaintext only after authenticating the entire record. Record lengths, timing, and carrier endpoint metadata remain visible.

## Shutdown and failures

An authenticated `0x01` ends only that direction. Reads then return EOF; the opposite direction may continue. No further records may be sent in the ended direction. Do not interpret trailing bytes as a new session on the same carrier.

A carrier EOF without an authenticated end marker is **unexpected EOF**, even at an otherwise clean record boundary. Previously authenticated records may already have been delivered. Applications requiring complete streams must check end-of-stream/application completion, not just successful intermediate reads.

Any invalid record, authentication error, malformed handshake, carrier error, partial write, or I/O timeout is terminal. Close the carrier and do not attempt resynchronization, retransmission on the same stream, or nonce rollback. A failed send may have delivered some ciphertext; application delivery semantics require their own acknowledgments. Immediate abort/Close does not synthesize an authenticated end marker. Set deadlines when sending an orderly close marker.

## Conformance evidence

- `testdata/wire-v1.json`: deterministic transcripts for both modes and multiple application prologues, generated by an independent, pinned `flynn/noise` implementation.
- `conn_wire_test.go`: checks all fixture bytes in both roles, with fragmented reads/writes, production confirmation handling, and production record I/O.
- `-tags=interop` tests: public constructors and TCP I/O against a separate executable that does not import this Noise package. The Noise tests cover both roles and modes, fragmented I/O, multi-record data, rejected keys and prologues, corrupt tags, replayed confirmations, and truncation.

See [interop/README.md](interop/README.md) for reproduction commands and [SECURITY.md](SECURITY.md) for security properties, limitations, and application responsibilities.
