# Interoperability tests

This separate test module uses `github.com/flynn/noise v1.1.0` and its own stream framing code. It does not import `git.onurgunduz.com/noise`. Versions and checksums are recorded in `go.mod` and `go.sum`.

The peer uses public test credentials and must not be deployed as a service. It connects only to loopback IP literals and has a bounded lifetime. Live handshakes generate random ephemeral keys; vector generation uses fixed ephemeral keys.

## Run the checks

Run these commands from the parent Noise module directory:

```sh
noise_check_dir=$(mktemp -d "$PWD/.interop-check.XXXXXX")
(
    cd interop
    go mod tidy -diff
    go mod verify
    go vet ./...
    go test -race -count=1 -timeout=2m ./...
    go build -trimpath -o "$noise_check_dir/reference-peer" ./cmd/peer
)
NOISE_REFERENCE_PEER="$noise_check_dir/reference-peer" go test -tags=interop -race -count=1 -timeout=3m -run '^TestReference' .
"$noise_check_dir/reference-peer" -vectors > "$noise_check_dir/wire-v1.json"
cmp testdata/wire-v1.json "$noise_check_dir/wire-v1.json"
rm -r "$noise_check_dir"
```

Tagged tests fail if `NOISE_REFERENCE_PEER` is missing or is not an absolute path. Ordinary tests use the checked-in fixtures and do not build the reference peer.

Each live test owns a loopback listener. The reference peer always dials it but can act as either Noise initiator or responder. The Noise tests cover XX and NNpsk0 in both roles, fragmented I/O, data spanning multiple records, handshake hashes, peer rejection, corrupt tags, replayed confirmations, and truncated streams.

Both Noise implementations use primitives from `golang.org/x/crypto`, so these checks compare protocol implementations, not independent implementations of the underlying primitives.

## Live scenario

The application prologue is ASCII `full-wire-interop/v1`. Role 0 is the initiator and role 1 is the responder. For role `r`, the static private key contains 32 copies of byte `0x11+r`. The PSK contains 32 copies of `0x42`.

A data pattern of size `n` and seed `s` has byte `i = (31*i+s) mod 256`. Requests use seed 17 and responses use seed 93. Requests flow from the endpoint under test to the reference peer regardless of handshake role.

The Noise scenario sends `2*16384+3` request bytes and authenticated EOF, followed by the same number of response bytes and authenticated EOF.

Faults occur after the peer accepts the complete authenticated request:

| Fault | Response behavior |
|---|---|
| `bad-tag` | Corrupts the first response record's tag |
| `replay-confirm` | Sends the nonce-zero confirmation again as application traffic |
| `truncate` | Sends valid response data without an authenticated close record |

## Wire fixtures

[testdata/wire-v1.json](../testdata/wire-v1.json) contains deterministic transcripts for both authentication modes and multiple application prologues. Each transcript includes framed handshakes, confirmations, repeated bidirectional data records, close records, and the final handshake hash. Its ephemeral private keys contain 32 copies of byte `0x31+r`.

The commands above regenerate into a temporary file and compare it with the fixture. A mismatch requires checking protocol behavior before replacing expected bytes. Fixture hashes and low-level handshake vector provenance are in [testdata/README.md](../testdata/README.md).
