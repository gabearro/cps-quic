## QUIC engine wrapper API for runtime-facing lifecycle management.

import cps/runtime
import ./connection
import ./endpoint

type
  QuicEngine* = ref object
    role*: QuicEndpointRole
    endpoint*: QuicEndpoint
    config*: QuicEndpointConfig

proc newQuicServerEngine*(bindHost: string = "0.0.0.0",
                          bindPort: int = 4433,
                          onConnection: QuicConnectionCallback = nil,
                          onStreamReadable: QuicStreamCallback = nil,
                          onDatagram: QuicDatagramCallback = nil,
                          onHandshakeState: QuicHandshakeStateCallback = nil,
                          onConnectionClosed: QuicConnectionClosedCallback = nil,
                          onPathValidated: QuicPathValidatedCallback = nil,
                          config: QuicEndpointConfig = defaultQuicEndpointConfig()): QuicEngine =
  ## Create a new QUIC server engine.
  QuicEngine(
    role: qerServer,
    config: config,
    endpoint: newQuicServerEndpoint(
      bindHost = bindHost,
      bindPort = bindPort,
      onConnection = onConnection,
      onStreamReadable = onStreamReadable,
      onDatagram = onDatagram,
      onHandshakeState = onHandshakeState,
      onConnectionClosed = onConnectionClosed,
      onPathValidated = onPathValidated,
      config = config
    )
  )

proc newQuicClientEngine*(bindHost: string = "0.0.0.0",
                          bindPort: int = 0,
                          onConnection: QuicConnectionCallback = nil,
                          onStreamReadable: QuicStreamCallback = nil,
                          onDatagram: QuicDatagramCallback = nil,
                          onHandshakeState: QuicHandshakeStateCallback = nil,
                          onConnectionClosed: QuicConnectionClosedCallback = nil,
                          onPathValidated: QuicPathValidatedCallback = nil,
                          config: QuicEndpointConfig = defaultQuicEndpointConfig()): QuicEngine =
  ## Create a new QUIC client engine.
  QuicEngine(
    role: qerClient,
    config: config,
    endpoint: newQuicClientEndpoint(
      bindHost = bindHost,
      bindPort = bindPort,
      onConnection = onConnection,
      onStreamReadable = onStreamReadable,
      onDatagram = onDatagram,
      onHandshakeState = onHandshakeState,
      onConnectionClosed = onConnectionClosed,
      onPathValidated = onPathValidated,
      config = config
    )
  )

proc listen*(engine: QuicEngine) =
  ## Start accepting incoming QUIC connections.
  if not engine.isNil and not engine.endpoint.isNil:
    engine.endpoint.listen()

proc connect*(engine: QuicEngine, remoteAddress: string, remotePort: int): CpsFuture[QuicConnection] =
  ## Open an outgoing QUIC connection.
  if engine.isNil or engine.endpoint.isNil:
    raise newException(ValueError, "QUIC engine is not initialized")
  engine.endpoint.connect(remoteAddress, remotePort)

## Close engine and release its owned resources.
proc close*(engine: QuicEngine,
            conn: QuicConnection,
            errorCode: uint64 = 0'u64,
            reason: string = ""): CpsVoidFuture =
  if engine.isNil or engine.endpoint.isNil:
    raise newException(ValueError, "QUIC engine is not initialized")
  engine.endpoint.close(conn, errorCode, reason)

proc shutdown*(engine: QuicEngine, closeSocket: bool = true) =
  ## Shut down engine and release its runtime resources.
  if not engine.isNil and not engine.endpoint.isNil:
    engine.endpoint.shutdown(closeSocket = closeSocket)

proc updatePath*(engine: QuicEngine,
                 conn: QuicConnection,
                 remoteAddress: string,
                 remotePort: int): CpsVoidFuture =
  ## Update path from the supplied state.
  if engine.isNil or engine.endpoint.isNil:
    raise newException(ValueError, "QUIC engine is not initialized")
  engine.endpoint.updatePath(conn, remoteAddress, remotePort)
