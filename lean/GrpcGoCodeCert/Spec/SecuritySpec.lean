/-
  GrpcGoCodeCert — Tier-1 Security Specifications (`<= 5.0%` project-owned LOC)
  Target: `grpc/grpc-go v1.86.0` (commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle

namespace GrpcGoCodeCert.Spec

/-- H01 (`CVE-2026-33186`): Admitted gRPC `:path` must start with `'/'` (47) and contain a service/method `'/'`. -/
def PathRoutingSafe (pathBytes : List Nat) (accepted : Bool) : Prop :=
  accepted = true → ∃ rest, pathBytes = 47 :: rest ∧ (47 ∈ rest)

/-- H02 (`CVE-2026-84303`): xDS RBAC header matcher normalization rejects `:scheme` / `grpc-*` (any case),
    eliminates ASCII uppercase bytes, and maps `host` (any case) to `:authority`. -/
def RbacHeaderNormSafe (lowerKey normKey : List Nat) (rejected : Bool) : Prop :=
  ((lowerKey = [58, 115, 99, 104, 101, 109, 101] ∨
    ConstellationCore.ByteSec.isPrefixOf [103, 114, 112, 99, 45] lowerKey = true) → rejected = true) ∧
  (rejected = false →
    (∀ b, b ∈ normKey → ¬(65 ≤ b ∧ b ≤ 90)) ∧
    (lowerKey = [104, 111, 115, 116] → normKey = [58, 97, 117, 116, 104, 111, 114, 105, 116, 121]))

/-- H03 (`CVE-2026-84304`): Receive-buffer compaction bounds uncompacted fragmented DATA backlog heap overhead. -/
def RecvBufferHeapBounded (maxHeap uncompactedLen uncompactedBytes : Nat) (unboundedObserved : Bool) : Prop :=
  unboundedObserved = false ∧
  (uncompactedLen = 0 ∨ uncompactedLen * 56 + uncompactedBytes ≤ maxHeap)

/-- H04 (`CVE-2026-84445`): Accepted HTTP/2 request has unambiguous `:authority`/`host` (`<= 1` each, `>= 1` total)
    normalized to exactly one `:authority` and zero `host` headers. -/
def AuthorityHeaderSafe (authCount hostCount effAuthCount effHostCount : Nat) (accepted : Bool) : Prop :=
  accepted = true →
    authCount ≤ 1 ∧ hostCount ≤ 1 ∧ (authCount = 1 ∨ hostCount = 1) ∧
    effAuthCount = 1 ∧ effHostCount = 0

/-- H05 (`GHSA-c8wq-grc8-qgrw`): `InTapHandle` pre-handler rejections cancel stream contexts with zero leaked timers. -/
def TapStreamLifecycleSafe (leakedTimers activeStreams maxStreams : Nat) : Prop :=
  leakedTimers = 0 ∧ activeStreams ≤ maxStreams

/-- H06 (`CVE-2023-44487`): HTTP/2 Rapid Reset handler quota bounds active handlers by `maxConcurrent`. -/
def RapidResetQuotaSafe (activeHandlers maxConcurrent : Nat) (quotaBreached : Bool) : Prop :=
  quotaBreached = false ∧ activeHandlers ≤ maxConcurrent

/-- M01: Length-prefixed gRPC frame header enforces valid compression flag and `BE32(len) <= maxLimit`. -/
def MaxRecvMsgSizeSafe (frameHdr : List Nat) (maxLimit : Nat) (accepted : Bool) : Prop :=
  accepted = true →
    ∃ flag len, frameHdr.length = 5 ∧ frameHdr.head? = some flag ∧
      (flag = 0 ∨ flag = 1) ∧
      ConstellationCore.WireJson.readBE32 frameHdr.tail = some len ∧
      len ≤ maxLimit

/-- M02: Validated non-binary gRPC metadata has non-empty key and printable ASCII `[0x20..0x7E]` values (0 NUL/CRLF). -/
def MetadataHeaderSafe (key val : List Nat) (isBin : Bool) (accepted : Bool) : Prop :=
  accepted = true →
    key ≠ [] ∧
    (isBin = false → ∀ b, b ∈ val → 32 ≤ b ∧ b ≤ 126 ∧ b ≠ 0 ∧ b ≠ 10 ∧ b ≠ 13)

end GrpcGoCodeCert.Spec
