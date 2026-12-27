version = "2.1.4"
author = "Gabriel Arrouye"
description = "QUIC transport implementation for the CPS Nim runtime."
license = "MIT"
srcDir = "src"
skipDirs = @["tests", "examples", "benchmarks", ".github"]

requires "nim >= 2.0.0"
requires "https://github.com/gabearro/cps-runtime == 2.1.4"
requires "https://github.com/gabearro/cps-tls == 2.1.4"

task checkDocs, "Verify developer documentation coverage":
  exec "python3 scripts/check_dev_docs.py"

task docs, "Generate the HTML API reference":
  exec "python3 scripts/build_docs.py"

task test, "Run the project test suite":
  exec "nim c -r tests/quic/test_quic_primitives.nim"
  exec "nim c -r tests/quic/test_quic_frame_codec_full.nim"
  exec "nim c -r tests/quic/test_quic_transport_params.nim"
  exec "nim c -r tests/quic/test_quic_recovery_loss_pto.nim"
  exec "nim c -r tests/quic/test_quic_retransmit_probe_scheduler.nim"
  exec "nim c -r tests/quic/test_quic_endpoint_shard_secrets.nim"

task testMms, "Run QUIC under ARC, ORC, and AtomicARC":
  for mm in ["arc", "orc", "atomicArc"]:
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_primitives.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_frame_codec_full.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_transport_params.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_recovery_loss_pto.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_retransmit_probe_scheduler.nim"
    exec "nim c -r --threads:on --mm:" & mm & " tests/quic/test_quic_endpoint_shard_secrets.nim"
