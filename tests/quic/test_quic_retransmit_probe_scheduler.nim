## QUIC PTO probe scheduling and retransmit queue tests.

import std/tables
import cps/quic

proc containsSpace(spaces: seq[QuicPacketNumberSpace], target: QuicPacketNumberSpace): bool =
  for s in spaces:
    if s == target:
      return true
  false

block testPtoProbeQueuesRetransmittableFrames:
  let conn = newQuicConnection(
    role = qcrClient,
    localConnId = @[0x01'u8, 0x02, 0x03, 0x04],
    peerConnId = @[0x05'u8, 0x06, 0x07, 0x08],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )

  discard conn.encodeUnprotectedPacket(
    qptShort,
    @[QuicFrame(kind: qfkStream, streamId: 0'u64, streamOffset: 0'u64, streamFin: false, streamData: @[0xAA'u8])]
  )
  conn.notePacketActuallySent()

  let expired = conn.ptoExpiredSpaces(high(int64))
  doAssert containsSpace(expired, qpnsApplication)

  let ptoBefore = conn.recovery.ptoCount
  conn.queuePtoProbe(qpnsApplication)
  let probeFrames = conn.popPendingRetransmitFrames(qpnsApplication)
  doAssert probeFrames.len > 0
  doAssert probeFrames[0].kind == qfkStream
  doAssert conn.sentPackets[2][0'u64].retransmittableFrames.len == 1,
    "queueing a probe must retain the original packet metadata"
  doAssert conn.recovery.ptoCount == ptoBefore + 1
  echo "PASS: QUIC PTO probe scheduler queues retransmittable frames"

block testPtoProbeFallsBackToPingWithoutStoredFrames:
  let conn = newQuicConnection(
    role = qcrClient,
    localConnId = @[0x31'u8, 0x32, 0x33, 0x34],
    peerConnId = @[0x41'u8, 0x42, 0x43, 0x44],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )
  conn.sentPackets[2][7'u64] = QuicSentPacket(
    packetType: qptShort,
    pn: 7'u64,
    sentAtMicros: 1'i64,
    payloadBytes: 1,
    ackEliciting: true,
    retransmittableFrames: @[]
  )
  conn.ptoDeadlineMicros[2] = 1'i64

  let ptoBefore = conn.recovery.ptoCount
  conn.queuePtoProbe(qpnsApplication)
  doAssert conn.pendingControlFrames.len == 1
  doAssert conn.pendingControlFrames[0].kind == qfkPing
  doAssert conn.recovery.ptoCount == ptoBefore + 1
  doAssert conn.ptoDeadlineMicros[2] > 1'i64
  echo "PASS: QUIC PTO falls back to PING without retransmittable frames"

block testPtoProbeCwndBypassAllowance:
  let conn = newQuicConnection(
    role = qcrClient,
    localConnId = @[0x0A'u8, 0x0B, 0x0C, 0x0D],
    peerConnId = @[0x11'u8, 0x12, 0x13, 0x14],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )

  discard conn.encodeUnprotectedPacket(
    qptShort,
    @[QuicFrame(kind: qfkStream, streamId: 4'u64, streamOffset: 0'u64, streamFin: false, streamData: @[0xCD'u8])]
  )
  conn.notePacketActuallySent()

  doAssert not conn.consumePtoCwndBypassAllowance()
  conn.queuePtoProbe(qpnsApplication)
  let probeFrames = conn.popPendingRetransmitFrames(qpnsApplication)
  doAssert probeFrames.len > 0
  discard conn.encodeUnprotectedPacket(qptShort, probeFrames)
  doAssert conn.consumePtoCwndBypassAllowance()
  doAssert not conn.consumePtoCwndBypassAllowance()
  echo "PASS: QUIC PTO probe grants one-shot cwnd bypass allowance"

block testAckOnlyQueueIsNotAckEliciting:
  let conn = newQuicConnection(
    role = qcrClient,
    localConnId = @[0x22'u8, 0x23, 0x24, 0x25],
    peerConnId = @[0x32'u8, 0x33, 0x34, 0x35],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )

  discard conn.encodeUnprotectedPacket(qptShort, @[buildAckFrame(@[1'u64])])
  doAssert not conn.nextPendingSendIsAckEliciting()
  doAssert conn.sentPackets[2].len == 0,
    "ACK-only packets must not allocate loss-recovery metadata"
  conn.notePacketActuallySent()

  discard conn.encodeUnprotectedPacket(
    qptShort,
    @[QuicFrame(kind: qfkStream, streamId: 8'u64, streamOffset: 0'u64, streamFin: false, streamData: @[0xEF'u8])]
  )
  doAssert conn.nextPendingSendIsAckEliciting()
  echo "PASS: QUIC send queue correctly classifies ACK-only datagrams"

block testServerDiscardsInitialSpaceAfterHandshakePacket:
  let conn = newQuicConnection(
    role = qcrServer,
    localConnId = @[0x51'u8, 0x52, 0x53, 0x54],
    peerConnId = @[0x61'u8, 0x62, 0x63, 0x64],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )
  discard conn.encodeUnprotectedPacket(qptInitial, @[QuicFrame(kind: qfkPing)])
  conn.notePacketActuallySent()
  doAssert conn.recovery.bytesInFlight > 0
  doAssert conn.sentPackets[0].len == 1

  conn.onPacketReceived(QuicPacket(
    header: QuicPacketHeader(packetType: qptHandshake),
    packetNumber: 0'u64,
    frames: @[QuicFrame(kind: qfkPing)]
  ))
  doAssert conn.sentPackets[0].len == 0
  doAssert conn.ptoDeadlineMicros[0] == 0
  doAssert conn.recovery.bytesInFlight == 0
  doAssert not conn.canEncodePacketType(qptInitial)
  echo "PASS: QUIC server discards Initial recovery and keys after Handshake"

block testClientDiscardsInitialSpaceAfterSendingHandshakePacket:
  let conn = newQuicConnection(
    role = qcrClient,
    localConnId = @[0x71'u8, 0x72, 0x73, 0x74],
    peerConnId = @[0x81'u8, 0x82, 0x83, 0x84],
    peerAddress = "127.0.0.1",
    peerPort = 4433
  )
  discard conn.encodeUnprotectedPacket(qptInitial, @[QuicFrame(kind: qfkPing)])
  conn.notePacketActuallySent()
  discard conn.encodeUnprotectedPacket(qptHandshake, @[QuicFrame(kind: qfkPing)])
  conn.notePacketActuallySent()
  doAssert conn.sentPackets[0].len == 0
  doAssert conn.ptoDeadlineMicros[0] == 0
  doAssert not conn.canEncodePacketType(qptInitial)
  echo "PASS: QUIC client discards Initial recovery and keys after Handshake send"

echo "All QUIC retransmit/probe scheduler tests passed"
