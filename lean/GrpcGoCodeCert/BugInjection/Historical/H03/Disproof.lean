/-
  H03 (`CVE-2026-84304` / `GHSA-vp52-pcj8-j9qc`): Operational `TransSys` disproof of pre-patch
  uncompacted `recvBuffer` (`internal/transport/transport.go:143-199` compaction disabled).
-/
import GrpcGoCodeCert.BugInjection.Historical.H03.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H03

open GrpcGoCodeCert.Spec
open ConstellationCore.Protocol

/-- Reverted pre-CVE-2026-84304 `recvBuffer.put`: appends every 1-byte DATA frame without compaction,
    applying the exact same symmetric `grpcRecvBufObserve` violation observer as clean `grpcRecvBufPutClean`. -/
def grpcRecvBufPutReverted (s : GrpcRecvBufState) (payloadLen : Nat) : GrpcRecvBufState :=
  let uLen := s.uncompactedLen + 1
  let uBytes := s.uncompactedBytes + payloadLen
  { backlogLen := s.backlogLen + 1
    uncompactedLen := uLen
    uncompactedBytes := uBytes
    unboundedObserved := grpcRecvBufObserve s.unboundedObserved uLen uBytes }

/-- Operational reverted step relation for `recvBuffer`. -/
inductive GrpcRecvBufStepReverted : GrpcRecvBufState → GrpcRecvBufState → Prop where
  | putData (s : GrpcRecvBufState) (payloadLen : Nat) (hpos : 0 < payloadLen) :
      GrpcRecvBufStepReverted s (grpcRecvBufPutReverted s payloadLen)

/-- Operational reverted `ConstellationCore.Protocol.TransSys`. -/
def grpcRecvBufSysReverted : TransSys GrpcRecvBufState :=
  { init := fun s => s = grpcRecvBufInit
    step := GrpcRecvBufStepReverted }

/-- State reached after `n` fragmented 1-byte DATA frames under reverted `recvBuffer`. -/
def grpcRecvBufRevN : Nat → GrpcRecvBufState
  | 0 => grpcRecvBufInit
  | n + 1 => grpcRecvBufPutReverted (grpcRecvBufRevN n) h03TinyFrameLen

private theorem h03_revN_reachable (n : Nat) :
    Reachable grpcRecvBufSysReverted (grpcRecvBufRevN n) := by
  induction n with
  | zero => exact Reachable.init rfl
  | succ k ih =>
    exact Reachable.step ih (GrpcRecvBufStepReverted.putData (grpcRecvBufRevN k) h03TinyFrameLen (by decide))

private theorem h03_revN_counts (n : Nat) :
    (grpcRecvBufRevN n).uncompactedLen = n ∧ (grpcRecvBufRevN n).uncompactedBytes = n := by
  induction n with
  | zero => exact ⟨rfl, rfl⟩
  | succ k ih =>
    exact ⟨congrArg Nat.succ ih.1, congrArg Nat.succ ih.2⟩

/-- Operational disproof: reverted `recvBuffer` reaches a state after 1025 one-byte frames
    that violates Tier-1 `RecvBufferHeapBounded`. -/
theorem h03_reverted_violates_spec :
    ¬ (∀ s, Reachable grpcRecvBufSysReverted s →
        RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
          s.uncompactedLen s.uncompactedBytes s.unboundedObserved) := by
  intro hall
  have h1025 := hall (grpcRecvBufRevN h03TriggerFrames) (h03_revN_reachable h03TriggerFrames)
  have hcnt := h03_revN_counts h03TriggerFrames
  cases h1025.2 with
  | inl hz =>
    rw [hcnt.1] at hz
    cases hz
  | inr hle =>
    rw [hcnt.1, hcnt.2] at hle
    exact Nat.not_lt_of_ge hle (by decide : GRPC_COMPACTION_THRESHOLD < h03TriggerFrames * 56 + h03TriggerFrames)

end GrpcGoCodeCert.BugInjection.Historical.H03
