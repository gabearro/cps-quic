version = "1.0.0"
author = "Gabriel Arroyo"
description = "QUIC transport implementation for the CPS Nim runtime."
license = "MIT"
srcDir = "src"
skipDirs = @["tests", "examples", "benchmarks", ".github"]

requires "nim >= 2.0.0"
requires "https://github.com/gabearro/cps-runtime == 1.0.0"
requires "https://github.com/gabearro/cps-tls == 1.0.0"

task test, "Run the project test suite":
  exec "nim c -r tests/quic/test_quic_primitives.nim"
  exec "nim c -r tests/quic/test_quic_frame_codec_full.nim"
  exec "nim c -r tests/quic/test_quic_transport_params.nim"
  exec "nim c -r tests/quic/test_quic_recovery_loss_pto.nim"

