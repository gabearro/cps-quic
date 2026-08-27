## QUIC UDP dispatcher.

import std/[tables, strutils, os]
import std/nativesockets
import cps/private/platform
import cps/runtime
import cps/io/udp

type
  QuicConnectionDirectory* = ref object
    byDcid*: Table[string, string]
    byPath*: Table[string, string]

  QuicDatagramHandler* = proc(data: seq[byte], address: string, port: int): CpsVoidFuture {.closure.}

  QuicDispatcher* = ref object
    socket*: UdpSocket
    maxDatagramSize*: int
    running*: bool
    onDatagram*: QuicDatagramHandler

const MaxQuicDatagramSendBatch* = 32

proc pathKey(address: string, port: int): string {.inline.} =
  address.toLowerAscii & ":" & $port

proc newQuicConnectionDirectory*(): QuicConnectionDirectory =
  ## Create a new QUIC connection directory.
  QuicConnectionDirectory(
    byDcid: initTable[string, string](),
    byPath: initTable[string, string]()
  )

proc register*(dir: QuicConnectionDirectory,
               dcidHex: string,
               address: string,
               port: int) =
  ## Register dispatcher with the current dispatcher.
  if dir.isNil or dcidHex.len == 0:
    return
  dir.byDcid[dcidHex] = dcidHex
  dir.byPath[pathKey(address, port)] = dcidHex

proc retire*(dir: QuicConnectionDirectory, dcidHex: string) =
  ## Retire the dispatcher entry and release its routing state.
  if dir.isNil or dcidHex.len == 0:
    return
  if dcidHex in dir.byDcid:
    dir.byDcid.del(dcidHex)
  var drop: seq[string] = @[]
  for key, cid in dir.byPath:
    if cid == dcidHex:
      drop.add key
  for key in drop:
    dir.byPath.del(key)

proc updatePath*(dir: QuicConnectionDirectory,
                 dcidHex: string,
                 address: string,
                 port: int) =
  ## Update path from the supplied state.
  if dir.isNil or dcidHex.len == 0:
    return
  dir.byPath[pathKey(address, port)] = dcidHex

proc lookupByDcid*(dir: QuicConnectionDirectory, dcidHex: string): string =
  ## Look up by dcid in the current dispatcher.
  if dir.isNil or dcidHex.len == 0:
    return ""
  if dcidHex in dir.byDcid:
    return dir.byDcid[dcidHex]
  ""

proc lookupByPath*(dir: QuicConnectionDirectory, address: string, port: int): string =
  ## Look up by path in the current dispatcher.
  if dir.isNil:
    return ""
  let key = pathKey(address, port)
  if key in dir.byPath:
    return dir.byPath[key]
  ""

proc newQuicDispatcher*(bindHost: string,
                        bindPort: int,
                        onDatagram: QuicDatagramHandler,
                        maxDatagramSize: int = 2048,
                        domain: Domain = AF_INET,
                        socketBufferSize: int = 1024 * 1024,
                        reusePort: bool = false): QuicDispatcher =
  ## Create a new QUIC dispatcher.
  let sock = newUdpSocket(domain)
  sock.setBufferSizes(socketBufferSize, socketBufferSize)
  sock.bindAddr(bindHost, bindPort, reusePort = reusePort)
  QuicDispatcher(
    socket: sock,
    maxDatagramSize: maxDatagramSize,
    running: false,
    onDatagram: onDatagram
  )

proc start*(d: QuicDispatcher) =
  ## Start dispatcher and its asynchronous processing loop.
  if d.running:
    return
  d.running = true
  let debugEnabled = existsEnv("CPS_QUIC_DEBUG")
  d.socket.onRecvBorrowed(d.maxDatagramSize, proc(data: openArray[byte], srcAddr: Sockaddr_storage, addrLen: SockLen) =
    if not d.running:
      return
    if d.onDatagram.isNil:
      return
    let (host, port) = extractEndpoint(
      cast[ptr SockAddr](unsafeAddr srcAddr), addrLen)
    var packet = newSeqUninit[byte](data.len)
    if data.len > 0:
      copyMem(addr packet[0], unsafeAddr data[0], data.len)
    let fut = d.onDatagram(packet, host, port)
    if debugEnabled and not fut.isNil:
      fut.addCallback(proc() =
        if fut.hasError():
          let err = fut.getError()
          if err.isNil:
            echo "[cps-quic] onDatagram error: <unknown>"
          else:
            echo "[cps-quic] onDatagram error: " & err.msg
      )
    discard fut
  )

proc stop*(d: QuicDispatcher, closeSocket: bool = false) =
  ## Stop dispatcher and wake any pending work.
  if not d.running:
    if closeSocket and not d.socket.closed:
      d.socket.close()
    return
  d.running = false
  d.socket.cancelOnRecv()
  if closeSocket and not d.socket.closed:
    d.socket.close()

proc sendDatagram*(d: QuicDispatcher, data: seq[byte], address: string,
                   port: int): CpsVoidFuture =
  ## Send datagram through the active transport.
  d.socket.sendToAddrBytes(data, address, port)

proc trySendDatagram*(d: QuicDispatcher, data: openArray[byte], address: string,
                      port: int): bool {.inline.} =
  ## Avoid future/closure allocation for the normal writable-socket case.
  ## `false` lets the caller retain ownership and use async retry on EAGAIN.
  d.socket.trySendToAddrBytes(data, address, port)

proc trySendDatagramBatch*(d: QuicDispatcher,
                           datagrams: openArray[seq[byte]],
                           address: string,
                           port: int): int {.inline.} =
  ## Send a bounded same-destination datagram prefix in one kernel operation
  ## where supported. The return value is the number actually transmitted.
  d.socket.trySendToAddrBatchBytes(datagrams, address, port)
