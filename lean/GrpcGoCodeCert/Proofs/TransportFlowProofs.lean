/-
  GrpcGoCodeCert — Operational Protocol Proofs for Transport & Flow (H03, H05, H06)
  Consumes `ConstellationCore.Protocol.inv_holds_all_reachable` and `PairwiseWitness`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import GrpcGoCodeCert.Spec.TransportFlowSpec

namespace GrpcGoCodeCert.Proofs

open GrpcGoCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness

/-! ### H03 (`CVE-2026-84304`): Receive-Buffer Compaction Heap Bound -/

/-- Init + single-step invariant preservation for `grpcRecvBufSys`. -/
theorem h03_recvBufStep_preserves :
    InvPreserved grpcRecvBufSys
      (fun s => RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
        s.uncompactedLen s.uncompactedBytes s.unboundedObserved) := by
  refine ⟨fun s hs => by rw [hs]; exact ⟨rfl, Or.inl rfl⟩, ?_⟩
  intro s s' hinv hstep
  unfold RecvBufferHeapBounded at hinv ⊢
  cases hstep with
  | putNil =>
    unfold grpcRecvBufPutNil grpcRecvBufObserve
    rw [hinv.1]
    exact ⟨rfl, Or.inl rfl⟩
  | putData payloadLen _ =>
    unfold grpcRecvBufPutClean
    cases hutil : decide ((s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen) ≤
        GRPC_UTILIZATION_FACTOR * (s.uncompactedBytes + payloadLen)) with
    | true =>
      unfold grpcRecvBufObserve
      rw [hinv.1]
      exact ⟨rfl, Or.inl rfl⟩
    | false =>
      cases hth : decide ((s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen) ≤
          GRPC_COMPACTION_THRESHOLD) with
      | true =>
        have hle : (s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen) ≤
            GRPC_COMPACTION_THRESHOLD := of_decide_eq_true hth
        have hnotgt : ¬(GRPC_COMPACTION_THRESHOLD <
            (s.uncompactedLen + 1) * GRPC_RECV_MSG_SIZE + (s.uncompactedBytes + payloadLen)) :=
          Nat.not_lt_of_ge hle
        unfold grpcRecvBufObserve
        rw [hinv.1, decide_eq_false hnotgt]
        cases decide (0 < s.uncompactedLen + 1) with
        | false => exact ⟨rfl, Or.inr hle⟩
        | true => exact ⟨rfl, Or.inr hle⟩
      | false =>
        unfold grpcRecvBufObserve
        rw [hinv.1]
        exact ⟨rfl, Or.inl rfl⟩

/-- Every reachable state of `grpcRecvBufSys` satisfies Tier-1 `RecvBufferHeapBounded`. -/
theorem h03_recvBufSys_all_reachable_bounded :
    ∀ s, Reachable grpcRecvBufSys s →
      RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
        s.uncompactedLen s.uncompactedBytes s.unboundedObserved :=
  inv_holds_all_reachable grpcRecvBufSys
    (fun s => RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
      s.uncompactedLen s.uncompactedBytes s.unboundedObserved)
    h03_recvBufStep_preserves

/-- Exact cliff: 1024 one-byte fragments do not yet trigger compaction; 1025 one-byte fragments trigger compaction. -/
theorem h03_compaction_exact_cliff_1024_vs_1025 :
    grpcShouldCompactBacklog 1024 1024 = false ∧
    grpcShouldCompactBacklog 1025 1025 = true :=
  ⟨rfl, rfl⟩

/-! ### H05 (`GHSA-c8wq-grc8-qgrw`): `InTapHandle` Deferred Context Cancellation -/

/-- Init + single-step invariant preservation for `grpcTapSys`. -/
theorem h05_tapStep_preserves (maxStreams : Nat) :
    InvPreserved (grpcTapSys maxStreams)
      (fun s => TapStreamLifecycleSafe s.leakedTimers s.activeStreams s.maxStreams) := by
  refine ⟨fun s hs => by rw [hs]; exact ⟨rfl, Nat.zero_le maxStreams⟩, ?_⟩
  intro s s' hinv hstep
  unfold TapStreamLifecycleSafe at hinv ⊢
  cases hstep with
  | tapReject hasTimeout =>
    unfold grpcTapUnregisteredExit
    cases hasTimeout with
    | false => exact ⟨hinv.1, hinv.2⟩
    | true => exact ⟨hinv.1, hinv.2⟩
  | ctxDoneEarly hasTimeout =>
    unfold grpcTapUnregisteredExit
    cases hasTimeout with
    | false => exact ⟨hinv.1, hinv.2⟩
    | true => exact ⟨hinv.1, hinv.2⟩
  | overMaxStreams hasTimeout _ =>
    unfold grpcTapUnregisteredExit
    cases hasTimeout with
    | false => exact ⟨hinv.1, hinv.2⟩
    | true => exact ⟨hinv.1, hinv.2⟩
  | registerStream hlt =>
    exact ⟨hinv.1, Nat.succ_le_of_lt hlt⟩
  | closeStream _ =>
    exact ⟨hinv.1, Nat.le_trans (Nat.sub_le s.activeStreams 1) hinv.2⟩

/-- Every reachable state of `grpcTapSys` satisfies Tier-1 `TapStreamLifecycleSafe` (`leakedTimers = 0`). -/
theorem h05_tapSys_all_reachable_safe (maxStreams : Nat) :
    ∀ s, Reachable (grpcTapSys maxStreams) s →
      TapStreamLifecycleSafe s.leakedTimers s.activeStreams s.maxStreams :=
  inv_holds_all_reachable (grpcTapSys maxStreams)
    (fun s => TapStreamLifecycleSafe s.leakedTimers s.activeStreams s.maxStreams)
    (h05_tapStep_preserves maxStreams)

/-- Clean deferred `s.cancel()` yields zero leaked timers on `InTapHandle` rejection with active timeout. -/
theorem h05_tapOutcomeSafe_clean_defer_cancel :
    grpcTapOutcomeSafe 0 10 true true false true = true := rfl

/-! ### H06 (`CVE-2023-44487`): HTTP/2 Rapid Reset Handler Quota & Stream ID Ordering -/

/-- Init + single-step invariant preservation for `grpcRapidResetSys`. -/
theorem h06_rapidResetStep_preserves (maxConcurrent : Nat) :
    InvPreserved (grpcRapidResetSys maxConcurrent)
      (fun s => RapidResetQuotaSafe s.activeHandlers s.maxConcurrent s.quotaBreached) := by
  refine ⟨fun s hs => by rw [hs]; exact ⟨rfl, Nat.zero_le maxConcurrent⟩, ?_⟩
  intro s s' hinv hstep
  unfold RapidResetQuotaSafe at hinv ⊢
  cases hstep with
  | openStream _ hQuota =>
    unfold grpcRapidResetOpenNext
    have hle : s.activeHandlers + 1 ≤ s.maxConcurrent := Nat.succ_le_of_lt hQuota
    have hnotgt : ¬(s.maxConcurrent < s.activeHandlers + 1) := Nat.not_lt_of_ge hle
    rw [hinv.1, decide_eq_false hnotgt]
    exact ⟨rfl, hle⟩
  | rapidReset _ =>
    exact ⟨hinv.1, hinv.2⟩
  | finishHandler _ =>
    exact ⟨hinv.1, Nat.le_trans (Nat.sub_le s.activeHandlers 1) hinv.2⟩

/-- Every reachable state of `grpcRapidResetSys` satisfies Tier-1 `RapidResetQuotaSafe`
    even under arbitrary `RST_STREAM` rapid-reset interleavings. -/
theorem h06_rapidResetSys_all_reachable_safe (maxConcurrent : Nat) :
    ∀ s, Reachable (grpcRapidResetSys maxConcurrent) s →
      RapidResetQuotaSafe s.activeHandlers s.maxConcurrent s.quotaBreached :=
  inv_holds_all_reachable (grpcRapidResetSys maxConcurrent)
    (fun s => RapidResetQuotaSafe s.activeHandlers s.maxConcurrent s.quotaBreached)
    (h06_rapidResetStep_preserves maxConcurrent)

/-- `grpcStreamIdsValid` guarantees all stream IDs are odd and strictly increasing (`http2_server.go:383`). -/
theorem h06_streamIdsValid_sound (ids : List Nat) (h : grpcStreamIdsValid ids = true) :
    (∀ sid, sid ∈ ids → sid % 2 = 1) ∧
    (∀ (i j : Nat) (hi : i < ids.length) (hj : j < ids.length), i < j → ids[i] < ids[j]) := by
  have hodd : checkAll grpcOddStreamId ids = true := bool_and_left h
  have hinc : checkAllNatPairs (fun a b => decide (a < b)) ids = true := bool_and_right h
  refine ⟨?_, ?_⟩
  · intro sid hmem
    exact of_decide_eq_true (checkAll_sound grpcOddStreamId ids hodd sid hmem)
  · intro i j hi hj hij
    exact of_decide_eq_true (checkAllNatPairs_sound (fun a b => decide (a < b)) ids hinc i j hi hj hij)

/-- Rapid reset cannot spawn a new handler once `activeHandlers = maxConcurrent`, even if `activeTransport = 0`. -/
theorem h06_rapidResetCanSpawn_blocks_at_quota (maxConcurrent : Nat) :
    grpcRapidResetCanSpawn 0 maxConcurrent maxConcurrent = false := by
  unfold grpcRapidResetCanSpawn
  rw [decide_eq_false (Nat.lt_irrefl maxConcurrent)]
  cases decide (0 < maxConcurrent) <;> rfl

end GrpcGoCodeCert.Proofs
