/-
  GrpcGoCodeCert — Tier-2 Operational Transport & Flow Models (H03, H05, H06)
  Consumes `ConstellationCore.Protocol.TransSys` and `ConstellationCore.PairwiseWitness`
  with symmetric violation observers across clean and reverted transitions.
  Grounded in `grpc/grpc-go v1.86.0`:
    - `internal/transport/transport.go:56-199` (`recvBuffer.compactBacklogLocked`)
    - `internal/transport/http2_server.go:383, 535-605` (`operateHeaders` `streamRegistered` + `inTapHandle`)
    - `server.go:1092-1111, 1973-2000` (`serveStreams` `streamQuota` / `atomicSemaphore`)
-/
import Vendor.ConstellationCoreSingle
import GrpcGoCodeCert.Spec.SecuritySpec

namespace GrpcGoCodeCert.Spec

open ConstellationCore.Protocol
open ConstellationCore.PairwiseWitness

/-! ### H03 (`CVE-2026-84304`): HTTP/2 DATA Frame Fragmentation / Receive Buffer Compaction -/

/-- Exact 64-bit Go constants from `internal/transport/transport.go:56-73`. -/
def GRPC_RECV_MSG_SIZE : Nat := 56
def GRPC_UTILIZATION_FACTOR : Nat := 2
def GRPC_BUFFER_POOLING_THRESHOLD : Nat := 1024
def GRPC_COMPACTION_THRESHOLD : Nat := 58368 -- 1024 * (56 + 1)

/-- Operational state of `recvBuffer` backlog compaction (`transport.go:96-108`). -/
structure GrpcRecvBufState where
  backlogLen : Nat
  uncompactedLen : Nat
  uncompactedBytes : Nat
  unboundedObserved : Bool
  deriving Repr, DecidableEq

/-- Initial empty `recvBuffer` state. -/
def grpcRecvBufInit : GrpcRecvBufState :=
  { backlogLen := 0, uncompactedLen := 0, uncompactedBytes := 0, unboundedObserved := false }

/-- Decision predicate: does `compactBacklogLocked` trigger coalescing on `(uncompactedLen, uncompactedBytes)`? -/
def grpcShouldCompactBacklog (uLen uBytes : Nat) : Bool :=
  let heap := uLen * GRPC_RECV_MSG_SIZE + uBytes
  !(decide (heap ≤ GRPC_UTILIZATION_FACTOR * uBytes)) &&
  decide (GRPC_COMPACTION_THRESHOLD < heap)

/-- Shared symmetric overflow observer applied identically to clean and reverted `recvBuffer` transitions. -/
def grpcRecvBufObserve (prev : Bool) (uLen uBytes : Nat) : Bool :=
  prev || (decide (0 < uLen) && decide (GRPC_COMPACTION_THRESHOLD < uLen * GRPC_RECV_MSG_SIZE + uBytes))

/-- Single `recvBuffer.put` + `compactBacklogLocked` transition for a `payloadLen`-byte DATA frame (`transport.go:139-199`). -/
def grpcRecvBufPutClean (s : GrpcRecvBufState) (payloadLen : Nat) : GrpcRecvBufState :=
  match decide ((s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen) ≤
      GRPC_UTILIZATION_FACTOR * (s.uncompactedBytes + payloadLen)) with
  | true =>
    { backlogLen := s.backlogLen + 1, uncompactedLen := 0, uncompactedBytes := 0,
      unboundedObserved := grpcRecvBufObserve s.unboundedObserved 0 0 }
  | false =>
    match decide ((s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen) ≤
        GRPC_COMPACTION_THRESHOLD) with
    | true =>
      { backlogLen := s.backlogLen + 1
        uncompactedLen := s.uncompactedLen + 1
        uncompactedBytes := s.uncompactedBytes + payloadLen
        unboundedObserved := grpcRecvBufObserve s.unboundedObserved (s.uncompactedLen + 1) (s.uncompactedBytes + payloadLen) }
    | false =>
      { backlogLen := s.backlogLen + 1 - (s.uncompactedLen + 1) + 1
        uncompactedLen := 0, uncompactedBytes := 0,
        unboundedObserved := grpcRecvBufObserve s.unboundedObserved 0 0 }

/-- Single `recvBuffer.put` transition for a terminal EOF/error (`r.buffer == nil`, `transport.go:147-151`). -/
def grpcRecvBufPutNil (s : GrpcRecvBufState) : GrpcRecvBufState :=
  { backlogLen := s.backlogLen + 1, uncompactedLen := 0, uncompactedBytes := 0,
    unboundedObserved := grpcRecvBufObserve s.unboundedObserved 0 0 }

/-- Operational step relation for clean `recvBuffer` compaction. -/
inductive GrpcRecvBufStep : GrpcRecvBufState → GrpcRecvBufState → Prop where
  | putData (s : GrpcRecvBufState) (payloadLen : Nat) (hpos : 0 < payloadLen) :
      GrpcRecvBufStep s (grpcRecvBufPutClean s payloadLen)
  | putNil (s : GrpcRecvBufState) :
      GrpcRecvBufStep s (grpcRecvBufPutNil s)

/-- `ConstellationCore.Protocol.TransSys` for H03 receive-buffer compaction. -/
def grpcRecvBufSys : TransSys GrpcRecvBufState :=
  { init := fun s => s = grpcRecvBufInit
    step := GrpcRecvBufStep }

/-- Run a sequence of DATA frame payload lengths from `grpcRecvBufInit` (used for parity & golden vectors). -/
def grpcRecvBufRunClean : List Nat → GrpcRecvBufState
  | [] => grpcRecvBufInit
  | p :: rest => grpcRecvBufRunCleanAux (grpcRecvBufPutClean grpcRecvBufInit p) rest
where
  grpcRecvBufRunCleanAux (s : GrpcRecvBufState) : List Nat → GrpcRecvBufState
    | [] => s
    | p :: rest => grpcRecvBufRunCleanAux (grpcRecvBufPutClean s p) rest

/-! ### H05 (`GHSA-c8wq-grc8-qgrw`): `InTapHandle` Pre-Handler Rejection Context/Timer Cleanup -/

/-- Operational state of `http2Server.operateHeaders` stream context/timer lifecycle (`http2_server.go:535-625`). -/
structure GrpcTapState where
  activeStreams : Nat
  maxStreams : Nat
  leakedTimers : Nat
  deriving Repr, DecidableEq

/-- Initial transport state with configured `maxStreams`. -/
def grpcTapInit (maxStreams : Nat) : GrpcTapState :=
  { activeStreams := 0, maxStreams := maxStreams, leakedTimers := 0 }

/-- Shared symmetric leak observer for unregistered early-return exits from `operateHeaders`.
    When `hasTimeout = true` and `deferCancelRan = false`, the `context.WithTimeout` timer leaks. -/
def grpcTapUnregisteredExit (s : GrpcTapState) (hasTimeout deferCancelRan : Bool) : GrpcTapState :=
  { activeStreams := s.activeStreams
    maxStreams := s.maxStreams
    leakedTimers := s.leakedTimers + (if hasTimeout && !deferCancelRan then 1 else 0) }

/-- Executable single-RPC exit check for golden vectors: returns `true` iff no timer leaks and cap respected. -/
def grpcTapOutcomeSafe (activeStreams maxStreams : Nat) (hasTimeout tapRejects ctxDone deferCancelRan : Bool) : Bool :=
  let s : GrpcTapState := { activeStreams := activeStreams, maxStreams := maxStreams, leakedTimers := 0 }
  if decide (maxStreams ≤ activeStreams) then
    let s' := grpcTapUnregisteredExit s hasTimeout deferCancelRan
    decide (s'.leakedTimers = 0)
  else if tapRejects || ctxDone then
    let s' := grpcTapUnregisteredExit s hasTimeout deferCancelRan
    decide (s'.leakedTimers = 0)
  else
    decide (activeStreams + 1 ≤ maxStreams)

/-- Executable RPC admission outcome for live `InTapHandle` + `MaxStreams` golden-vector parity. -/
def grpcTapRpcAdmitted (activeStreams maxStreams : Nat) (tapRejects ctxDone : Bool) : Bool :=
  decide (activeStreams < maxStreams) && !tapRejects && !ctxDone

/-- Operational step relation for clean `http2Server.operateHeaders` (`streamRegistered` deferred `s.cancel()`). -/
inductive GrpcTapStep : GrpcTapState → GrpcTapState → Prop where
  | tapReject (s : GrpcTapState) (hasTimeout : Bool) :
      GrpcTapStep s (grpcTapUnregisteredExit s hasTimeout true)
  | ctxDoneEarly (s : GrpcTapState) (hasTimeout : Bool) :
      GrpcTapStep s (grpcTapUnregisteredExit s hasTimeout true)
  | overMaxStreams (s : GrpcTapState) (hasTimeout : Bool) (hfull : s.maxStreams ≤ s.activeStreams) :
      GrpcTapStep s (grpcTapUnregisteredExit s hasTimeout true)
  | registerStream (s : GrpcTapState) (hlt : s.activeStreams < s.maxStreams) :
      GrpcTapStep s { activeStreams := s.activeStreams + 1, maxStreams := s.maxStreams, leakedTimers := s.leakedTimers }
  | closeStream (s : GrpcTapState) (hpos : 0 < s.activeStreams) :
      GrpcTapStep s { activeStreams := s.activeStreams - 1, maxStreams := s.maxStreams, leakedTimers := s.leakedTimers }

/-- `ConstellationCore.Protocol.TransSys` for H05 `InTapHandle` context/timer cleanup. -/
def grpcTapSys (maxStreams : Nat) : TransSys GrpcTapState :=
  { init := fun s => s = grpcTapInit maxStreams
    step := GrpcTapStep }

/-! ### H06 (`CVE-2023-44487`): HTTP/2 Rapid Reset (`RST_STREAM`) Concurrent Handler Quota -/

/-- Strictly increasing odd client HTTP/2 stream ID check via `PairwiseWitness.checkAllNatPairs`
    (`http2_server.go:383`: `streamID % 2 != 1 || streamID <= t.maxStreamID`). -/
def grpcOddStreamId (sid : Nat) : Bool :=
  decide (sid % 2 = 1)

def grpcStreamIdsValid (ids : List Nat) : Bool :=
  ConstellationCore.CertComb.checkAll grpcOddStreamId ids &&
  checkAllNatPairs (fun a b => decide (a < b)) ids

/-- Operational state of HTTP/2 transport streams vs. spawned RPC handler goroutines (`server.go:1092-1111`). -/
structure GrpcRapidResetState where
  activeTransportStreams : Nat
  activeHandlers : Nat
  maxConcurrent : Nat
  quotaBreached : Bool
  deriving Repr, DecidableEq

/-- Initial Rapid Reset connection state. -/
def grpcRapidResetInit (maxConcurrent : Nat) : GrpcRapidResetState :=
  { activeTransportStreams := 0
    activeHandlers := 0
    maxConcurrent := maxConcurrent
    quotaBreached := false }

/-- Shared symmetric quota-breach observer applied identically to clean and reverted `openStream` steps. -/
def grpcRapidResetOpenNext (s : GrpcRapidResetState) : GrpcRapidResetState :=
  { activeTransportStreams := s.activeTransportStreams + 1
    activeHandlers := s.activeHandlers + 1
    maxConcurrent := s.maxConcurrent
    quotaBreached := s.quotaBreached || decide (s.maxConcurrent < s.activeHandlers + 1) }

/-- Operational step relation for clean `grpc-go v1.86.0` (`MaxStreams` + `streamQuota.acquire()`). -/
inductive GrpcRapidResetStep : GrpcRapidResetState → GrpcRapidResetState → Prop where
  | openStream (s : GrpcRapidResetState)
      (hTr : s.activeTransportStreams < s.maxConcurrent)
      (hQuota : s.activeHandlers < s.maxConcurrent) :
      GrpcRapidResetStep s (grpcRapidResetOpenNext s)
  | rapidReset (s : GrpcRapidResetState) (hpos : 0 < s.activeTransportStreams) :
      GrpcRapidResetStep s
        { activeTransportStreams := s.activeTransportStreams - 1
          activeHandlers := s.activeHandlers
          maxConcurrent := s.maxConcurrent
          quotaBreached := s.quotaBreached }
  | finishHandler (s : GrpcRapidResetState) (hpos : 0 < s.activeHandlers) :
      GrpcRapidResetStep s
        { activeTransportStreams := s.activeTransportStreams
          activeHandlers := s.activeHandlers - 1
          maxConcurrent := s.maxConcurrent
          quotaBreached := s.quotaBreached }

/-- `ConstellationCore.Protocol.TransSys` for H06 Rapid Reset handler quota. -/
def grpcRapidResetSys (maxConcurrent : Nat) : TransSys GrpcRapidResetState :=
  { init := fun s => s = grpcRapidResetInit maxConcurrent
    step := GrpcRapidResetStep }

/-- Executable admission check for a Rapid Reset burst step (`server.go:1095` + `http2_server.go:560`). -/
def grpcRapidResetCanSpawn (activeTransport activeHandlers maxConcurrent : Nat) : Bool :=
  decide (activeTransport < maxConcurrent) && decide (activeHandlers < maxConcurrent)

end GrpcGoCodeCert.Spec
