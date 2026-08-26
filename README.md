# CPS QUIC

A native QUIC transport implementation for the CPS runtime. The package
contains the wire codecs, packet protection, stream and connection state,
recovery, path validation, endpoint lifecycle, and the runtime-facing engine
used by HTTP/3.

The implementation is kept separate from HTTP on purpose. QUIC is a transport;
`cps-http` builds HTTP/3, QPACK, WebTransport, and MASQUE on top of it.

## Features

- QUIC v1 and v2 packet handling
- RFC 9000 variable integers and frame codecs
- Initial secret derivation and AES-GCM packet protection
- Transport-parameter validation
- Stream state and connection-level flow control
- ACK tracking, loss recovery, PTO, RTT, and congestion control
- Retry tokens, stateless reset, and connection-ID rotation
- Path validation and connection migration
- QUIC DATAGRAM support
- Client/server endpoints with CPS callbacks
- qlog and TLS key-log hooks
- BoringSSL-backed QUIC TLS handshake integration

## Requirements

- Nim 2.0 or newer
- [cps-runtime](https://github.com/gabearro/cps-runtime)
- [cps-tls](https://github.com/gabearro/cps-tls)

## Install

```sh
nimble install https://github.com/gabearro/cps-quic@#v1.0.2
```

## Protocol primitives

```nim
import cps/quic

let encoded = encodeQuicVarInt(15_293)
var offset = 0
let decoded = decodeQuicVarInt(encoded, offset)

doAssert decoded == 15_293
doAssert offset == encoded.len
```

The barrel module also exposes frame, packet, transport-parameter, recovery,
stream, connection, endpoint, and engine APIs.

## Client engine

```nim
import cps
import cps/quic

proc main(): CpsVoidFuture {.cps.} =
  var config = defaultQuicEndpointConfig()
  config.serverName = "localhost"
  config.alpn = @["h3"]

  let engine = newQuicClientEngine(config = config)
  let connection = await engine.connect("127.0.0.1", 4433)

  let stream = connection.openLocalBidiStream()
  echo "opened stream ", stream.id

  await engine.close(connection, reason = "done")
  engine.shutdown()

runCps(main())
```

Full client/server handshakes require BoringSSL because OpenSSL does not expose
the QUIC TLS hooks used by this implementation.

## BoringSSL build

```sh
bash scripts/build_boringssl.sh
nim c -r -d:useBoringSSL your_program.nim
```

Codec, recovery, transport-parameter, and packet-protection tests do not need a
live QUIC peer.

## Module map

| Module | Responsibility |
| --- | --- |
| `cps/quic/frame` | Frame encoding and decoding |
| `cps/quic/packet` | Long/short headers and packet numbers |
| `cps/quic/packet_protection` | AEAD and header protection |
| `cps/quic/recovery` | ACK, loss, PTO, RTT, congestion state |
| `cps/quic/streams` | QUIC stream state |
| `cps/quic/connection` | Connection state and flow control |
| `cps/quic/endpoint` | UDP lifecycle and connection dispatch |
| `cps/quic/engine` | Small runtime-facing client/server wrapper |

## Development

Read the [QUIC developer guide](docs/development.md) before changing public
APIs, ownership, protocol state, or execution behavior.

```sh
nimble install -d -y
nimble checkDocs
nimble docs
nimble test
nimble testMms
```

The library supports ARC, ORC, and AtomicARC. `nimble testMms` runs the
same supported surface under all three memory managers.

`nimble docs` writes the generated API reference to
[`docs/api/theindex.html`](docs/api/theindex.html).

The test suite includes RFC vectors, frame round-trips, transport-parameter
validation, and deterministic recovery/loss scenarios.

## License

MIT
