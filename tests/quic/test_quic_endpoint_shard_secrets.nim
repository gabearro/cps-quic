## Reuseport endpoint shards share wire secrets without sharing managed memory.

import cps/quic/endpoint

const WorkerCount = 8

var observed: array[WorkerCount, array[64, byte]]

proc makeConfig(workerId: int) {.thread, gcsafe.} =
  let cfg = defaultQuicEndpointConfig()
  doAssert cfg.tokenSecretKey.len == 32
  doAssert cfg.statelessResetSecret.len == 32
  for i in 0 ..< 32:
    observed[workerId][i] = cfg.tokenSecretKey[i]
    observed[workerId][32 + i] = cfg.statelessResetSecret[i]

var workers: array[WorkerCount, Thread[int]]
for i in 0 ..< WorkerCount:
  createThread(workers[i], makeConfig, i)
for i in 0 ..< WorkerCount:
  joinThread(workers[i])

for workerId in 1 ..< WorkerCount:
  doAssert observed[workerId] == observed[0]

var differentSecrets = false
for i in 0 ..< 32:
  if observed[0][i] != observed[0][32 + i]:
    differentSecrets = true
    break
doAssert differentSecrets

var first = defaultQuicEndpointConfig()
let second = defaultQuicEndpointConfig()
first.tokenSecretKey[0] = first.tokenSecretKey[0] xor 0xff'u8
doAssert first.tokenSecretKey[0] != second.tokenSecretKey[0]

echo "PASS: endpoint shards share wire secrets through thread-local copies"
