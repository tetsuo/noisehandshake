# Known-answer vectors

All keys in these fixtures are public test data. Fixed ephemeral keys are used only to reproduce expected bytes.

## Stream protocol

`wire-v1.json` contains complete framed transcripts for XX and NNpsk0 with multiple application prologues. It includes confirmations, bidirectional application records, authenticated close records, and final handshake hashes. `conn_wire_test.go` checks both roles with whole and fragmented I/O.

The generator and live TCP peer are in the separate [interop module](../interop/README.md). That module does not import this Noise package. Its README contains regeneration and comparison commands.

SHA-256:

```text
11db05444e9810ecd8e99a13d961f40e2ceb9a0369401bd52feb60cf5f5e7784  wire-v1.json
```

## Handshake and transport vectors

`vectors_test.go` checks handshake bytes, plaintext, final handshake hashes, and transport ciphertext in both directions. These tests use static fixtures without adding a reference implementation to the package's dependency graph.

### Cacophony

`cacophony.json` contains the NN, NNpsk0, XX, IK, and XK `25519_ChaChaPoly_BLAKE2b` vectors from [Cacophony revision 8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247](https://github.com/centromere/cacophony/blob/8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247/vectors/cacophony.txt). The five entries retain the upstream values; only selection and JSON formatting differ.

The upstream project uses the Unlicense. Its notice is preserved in [CACOPHONY-LICENSE](CACOPHONY-LICENSE).

SHA-256:

```text
3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae  upstream cacophony.txt
21f305850b033a76d23b4463da3b8ddb8a53bce2ca69a35bebc1a2fa3b2041fc  cacophony.json
```

### XXpsk0

`flynn-xxpsk0.json` uses the Cacophony XX vector's static keys, ephemeral keys, and payloads, with the PSK from its NNpsk0 vector. Its expected bytes are generated with `github.com/flynn/noise v1.1.0`.

Reference module checksum:

```text
h1:KjPQoQCEFdZDiP03phOvGi11+SVVhBG2wOWAorLsstg=
```

Fixture SHA-256:

```text
618abfb81542176b446e0a9f413b22b1ea41b0156e1d2a01579f715fee865bd7  flynn-xxpsk0.json
```

Regenerate from the Noise module directory using the reference module's pinned dependencies:

```sh
noise_vector_dir=$(mktemp -d "$PWD/.vector-check.XXXXXX")
(
    cd interop
    go run ../testdata/generate-xxpsk0.go ../testdata/cacophony.json > "$noise_vector_dir/xxpsk0.json"
)
cmp testdata/flynn-xxpsk0.json "$noise_vector_dir/xxpsk0.json"
rm -r "$noise_vector_dir"
```
