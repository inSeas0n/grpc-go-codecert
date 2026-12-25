/-
  H06 (`CVE-2023-44487`): Non-vacuity proofs for clean HTTP/2 Rapid Reset `streamQuota`.
-/
import GrpcGoCodeCert.BugInjection.Historical.H06.Witness
import GrpcGoCodeCert.Proofs.TransportFlowProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H06

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs
open ConstellationCore.Protocol

theorem h06_clean_accepts_first_stream :
    grpcRapidResetCanSpawn 0 0 h06MaxConcurrent = true := rfl

theorem h06_clean_blocks_second_after_rapid_reset :
    grpcRapidResetCanSpawn 0 1 h06MaxConcurrent = false := rfl

theorem h06_clean_valid_stream_ids :
    grpcStreamIdsValid h06ValidStreamIds = true := rfl

theorem h06_clean_after_open_and_reset_safe :
    let s2 : GrpcRapidResetState :=
      { activeTransportStreams := 0, activeHandlers := 1, maxConcurrent := h06MaxConcurrent, quotaBreached := false }
    Reachable (grpcRapidResetSys h06MaxConcurrent) s2 ∧
    RapidResetQuotaSafe s2.activeHandlers s2.maxConcurrent s2.quotaBreached := by
  have hr1 : Reachable (grpcRapidResetSys h06MaxConcurrent)
      (grpcRapidResetOpenNext (grpcRapidResetInit h06MaxConcurrent)) :=
    Reachable.step (Reachable.init rfl)
      (GrpcRapidResetStep.openStream (grpcRapidResetInit h06MaxConcurrent) (by decide) (by decide))
  have hr2 : Reachable (grpcRapidResetSys h06MaxConcurrent)
      { activeTransportStreams := 0, activeHandlers := 1, maxConcurrent := h06MaxConcurrent, quotaBreached := false } :=
    Reachable.step hr1 (GrpcRapidResetStep.rapidReset _ (by decide))
  exact ⟨hr2, h06_rapidResetSys_all_reachable_safe h06MaxConcurrent _ hr2⟩

end GrpcGoCodeCert.BugInjection.Historical.H06
