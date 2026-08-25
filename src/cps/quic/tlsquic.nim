## BoringSSL QUIC-TLS glue declarations for direct QUIC integration.

when not defined(useBoringSSL):
  {.error: "tlsquic.nim requires -d:useBoringSSL".}

import std/openssl
import ./types
import cps/tls/boringssl_compat

type
  SslEncryptionLevel* {.size: sizeof(cint).} = enum
    selInitial = 0
    selEarlyData = 1
    selHandshake = 2
    selApplication = 3

  SslCipher* = object

  SslQuicSetReadSecretCb* = proc(ssl: SslPtr,
                                 level: SslEncryptionLevel,
                                 cipher: ptr SslCipher,
                                 secret: ptr uint8,
                                 secretLen: csize_t): cint {.cdecl.}
  SslQuicSetWriteSecretCb* = proc(ssl: SslPtr,
                                  level: SslEncryptionLevel,
                                  cipher: ptr SslCipher,
                                  secret: ptr uint8,
                                  secretLen: csize_t): cint {.cdecl.}
  SslQuicAddHandshakeDataCb* = proc(ssl: SslPtr,
                                    level: SslEncryptionLevel,
                                    data: ptr uint8,
                                    dataLen: csize_t): cint {.cdecl.}
  SslQuicFlushFlightCb* = proc(ssl: SslPtr): cint {.cdecl.}
  SslQuicSendAlertCb* = proc(ssl: SslPtr,
                             level: SslEncryptionLevel,
                             alert: uint8): cint {.cdecl.}

  SslQuicMethod* {.bycopy.} = object
    setReadSecret*: SslQuicSetReadSecretCb
    setWriteSecret*: SslQuicSetWriteSecretCb
    addHandshakeData*: SslQuicAddHandshakeDataCb
    flushFlight*: SslQuicFlushFlightCb
    sendAlert*: SslQuicSendAlertCb

## Expose the native `SSL_CTX_set_quic_method` binding used by the TLS transport.
proc SSL_CTX_set_quic_method*(ctx: SslCtx,
                              quicMethod: ptr SslQuicMethod): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_set_quic_method` binding used by the TLS transport.
proc SSL_set_quic_method*(ssl: SslPtr,
                          quicMethod: ptr SslQuicMethod): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_set_quic_transport_params` binding used by the TLS transport.
proc SSL_set_quic_transport_params*(ssl: SslPtr,
                                    params: ptr uint8,
                                    paramsLen: csize_t): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_get_peer_quic_transport_params` binding used by the TLS transport.
proc SSL_get_peer_quic_transport_params*(ssl: SslPtr,
                                         outParams: ptr ptr uint8,
                                         outLen: ptr csize_t)
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_provide_quic_data` binding used by the TLS transport.
proc SSL_provide_quic_data*(ssl: SslPtr,
                            level: SslEncryptionLevel,
                            data: ptr uint8,
                            dataLen: csize_t): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_process_quic_post_handshake` binding used by the TLS transport.
proc SSL_process_quic_post_handshake*(ssl: SslPtr): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_quic_read_level` binding used by the TLS transport.
proc SSL_quic_read_level*(ssl: SslPtr): SslEncryptionLevel
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_quic_write_level` binding used by the TLS transport.
proc SSL_quic_write_level*(ssl: SslPtr): SslEncryptionLevel
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_quic_max_handshake_flight_len` binding used by the TLS transport.
proc SSL_quic_max_handshake_flight_len*(ssl: SslPtr,
                                        level: SslEncryptionLevel): csize_t
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_CIPHER_get_id` binding used by the TLS transport.
proc SSL_CIPHER_get_id*(cipher: ptr SslCipher): culong
  {.cdecl, dynlib: DLLSSLName, importc.}

proc quicLevelFromSpace*(space: QuicPacketNumberSpace): SslEncryptionLevel {.inline.} =
  ## Expose the native `quicLevelFromSpace` binding used by the TLS transport.
  case space
  of qpnsInitial: selInitial
  of qpnsHandshake: selHandshake
  of qpnsApplication: selApplication

proc spaceFromQuicLevel*(level: SslEncryptionLevel): QuicPacketNumberSpace =
  ## Expose the native `spaceFromQuicLevel` binding used by the TLS transport.
  case level
  of selInitial: qpnsInitial
  of selHandshake: qpnsHandshake
  of selApplication, selEarlyData:
    # For transport purposes, early-data and application-data use application space.
    qpnsApplication
