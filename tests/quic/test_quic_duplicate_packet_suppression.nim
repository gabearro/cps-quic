## QUIC duplicate packet suppression and reordered-packet acceptance.

import cps/quic

proc mkShortDatagramPacket(pn: uint64, payload: seq[byte]): QuicPacket =
  QuicPacket(
    header: QuicPacketHeader(
      packetType: qptShort,
      version: QuicVersion1,
      dstConnId: @[0xA1'u8, 0xA2, 0xA3, 0xA4],
      srcConnId: @[0xB1'u8, 0xB2, 0xB3, 0xB4],
      token: @[],
      keyPhase: false,
      packetNumberLen: 2,
      payloadLen: -1
    ),
    packetNumber: pn,
    frames: @[
      QuicFrame(kind: qfkDatagram, datagramData: payload)
    ]
  )

block testDuplicatePacketDroppedButReorderedPacketAccepted:
  var conn = newQuicConnection(
    role = qcrServer,
    localConnId = @[0xA1'u8, 0xA2, 0xA3, 0xA4],
    peerConnId = @[0xB1'u8, 0xB2, 0xB3, 0xB4],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )

  let packet42 = mkShortDatagramPacket(42'u64, @[0x42'u8])
  let packet41 = mkShortDatagramPacket(41'u64, @[0x41'u8])

  # In-order, then reordered older packet, then duplicate of the first.
  conn.onPacketReceived(packet42)
  conn.onPacketReceived(packet41)
  conn.onPacketReceived(packet42)

  let datagrams = conn.popIncomingDatagrams()
  doAssert datagrams.len == 2, "duplicate packet should not reapply DATAGRAM frame"
  doAssert datagrams[0] == @[0x42'u8]
  doAssert datagrams[1] == @[0x41'u8]

  # Duplicate arrivals are suppressed from ACK queue growth.
  let acks = conn.consumePendingAcks(qpnsApplication)
  doAssert acks.len == 2
  let ack = buildAckFrame(acks)
  doAssert ack.kind == qfkAck
  doAssert ack.largestAcked == 42'u64
  doAssert ack.firstAckRange == 1'u64
  echo "PASS: QUIC duplicate packet suppression preserves reordered packets"

block testAckOnlyPacketDoesNotElicitAck:
  let conn = newQuicConnection(
    role = qcrServer,
    localConnId = @[0xC1'u8],
    peerConnId = @[0xD1'u8],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )
  conn.onPacketReceived(QuicPacket(
    header: QuicPacketHeader(packetType: qptShort),
    packetNumber: 1'u64,
    frames: @[QuicFrame(
      kind: qfkAck,
      largestAcked: 0'u64,
      ackDelay: 0'u64,
      firstAckRange: 0'u64,
      extraRanges: @[]
    )]
  ))
  doAssert conn.consumePendingAcks(qpnsApplication).len == 0,
    "ACK-only packets must not elicit ACKs"
  echo "PASS: QUIC ACK-only packets do not create ACK loops"

block testApplicationAcksUseTwoPacketDelayedPolicy:
  let conn = newQuicConnection(
    role = qcrServer,
    localConnId = @[0x35'u8],
    peerConnId = @[0x36'u8],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )
  let first = QuicPacket(
    header: QuicPacketHeader(packetType: qptShort),
    packetNumber: 11'u64,
    frames: @[QuicFrame(kind: qfkPing)]
  )
  conn.onPacketReceived(first)
  doAssert conn.consumeStandaloneAcks(qpnsApplication, 0'i64).len == 0,
    "the first application packet should wait for ACK piggybacking"

  var second = first
  second.packetNumber = 12'u64
  conn.onPacketReceived(second)
  let acks = conn.consumeStandaloneAcks(qpnsApplication, 0'i64)
  doAssert acks.len == 2,
    "the second application packet must trigger the delayed ACK"

  var isolated = first
  isolated.packetNumber = 13'u64
  conn.onPacketReceived(isolated)
  doAssert conn.consumeStandaloneAcks(qpnsApplication, high(int64)).len == 1,
    "an isolated application packet must be ACKed by max_ack_delay"
  echo "PASS: QUIC application ACKs use two-packet/max-delay policy"

echo "All QUIC duplicate packet suppression tests passed"
