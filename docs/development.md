# QUIC developer guide

The QUIC package separates wire codecs from connection state and UDP lifecycle.
That boundary matters: codecs are deterministic, connection transitions are
stateful, and endpoints are responsible for asynchronous I/O and dispatch.

## Source layout

| Path | Responsibility |
| --- | --- |
| `frame`, `packet`, `varint` | QUIC wire encoding and decoding |
| `packet_protection`, `hkdf` | AEAD, header protection, and key derivation |
| `transport_params`, `token` | Handshake parameters and protected tokens |
| `streams` | Stream offsets, flow control, FIN state, and buffering |
| `recovery` | RTT, ACK processing, loss detection, PTO, congestion state |
| `path` | Address validation, migration, and amplification limits |
| `connection` | Packet-number spaces and complete connection state |
| `handshake`, `tlsquic` | BoringSSL QUIC-TLS integration |
| `endpoint`, `dispatcher` | UDP ownership and connection routing |
| `engine` | Small client/server API over endpoints |

## Packet flow

An endpoint reads one UDP datagram and dispatches it by destination connection
ID or validated path. The connection removes header protection, reconstructs
the packet number, decrypts the payload, applies frames, and queues any ACK or
control response. Sending performs those steps in reverse while recovery state
records the packet before the datagram leaves the socket.

## Invariants

- Packet numbers increase independently in Initial, Handshake, and Application
  spaces.
- A received frame is applied only after packet authentication succeeds.
- Flow-control offsets never move backward.
- Unvalidated paths remain subject to the amplification limit.
- Key updates retain the previous receive keys for the allowed transition
  window and never reuse a nonce with the same key.
- ACK and loss processing refer only to packets that were actually sent.
- Endpoint state and its UDP socket stay on the owning runtime.

## Extending the protocol

Add a frame in three places: the shared type, the decoder, and the encoder.
Then define its connection-state transition and recovery behavior. Keep parsing
strict about truncation, forbidden values, and duplicate transport parameters.

Every exported callable needs `##` developer documentation. Codec comments
state the wire representation. State-machine comments state the transition and
ownership. Native TLS bindings identify the BoringSSL operation they expose.

## Validation

```sh
nimble checkDocs
nimble docs
nimble test
```

The generated Nim API reference is committed under `docs/api`; open
`docs/api/theindex.html` to search exported symbols and their `##` docstrings.

Use deterministic vectors for codecs and crypto. Use state-driven tests for
ACK, loss, PTO, migration, Retry, key updates, and stream limits. Live interop
is additional evidence; it does not replace the deterministic suite.
