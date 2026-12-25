/-
  H06 (`CVE-2023-44487` / `GHSA-m425-mq94-257g`): Operational `TransSys` disproof of pre-patch
  Rapid Reset handler spawning (`server.go:1092-1097` `streamQuota.acquire()` removed).
-/
import GrpcGoCodeCert.BugInjection.Historical.H06.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H06

open GrpcGoCodeCert.Spec
open ConstellationCore.Protocol

/-- Operational reverted step relation: checks only transport `activeTransportStreams < maxConcurrent`
    (dropping `streamQuota.acquire()`), while applying the exact same symmetric `grpcRapidResetOpenNext`
    observer as clean `GrpcRapidResetStep`. -/
inductive GrpcRapidResetStepReverted : GrpcRapidResetState → GrpcRapidResetState → Prop where
  | openStream (s : GrpcRapidResetState)
      (hTr : s.activeTransportStreams < s.maxConcurrent) :
      GrpcRapidResetStepReverted s (grpcRapidResetOpenNext s)
  | rapidReset (s : GrpcRapidResetState) (hpos : 0 < s.activeTransportStreams) :
      GrpcRapidResetStepReverted s
        { activeTransportStreams := s.activeTransportStreams - 1
          activeHandlers := s.activeHandlers
          maxConcurrent := s.maxConcurrent
          quotaBreached := s.quotaBreached }
  | finishHandler (s : GrpcRapidResetState) (hpos : 0 < s.activeHandlers) :
      GrpcRapidResetStepReverted s
        { activeTransportStreams := s.activeTransportStreams
          activeHandlers := s.activeHandlers - 1
          maxConcurrent := s.maxConcurrent
          quotaBreached := s.quotaBreached }

/-- Operational reverted `ConstellationCore.Protocol.TransSys`. -/
def grpcRapidResetSysReverted (maxConcurrent : Nat) : TransSys GrpcRapidResetState :=
  { init := fun s => s = grpcRapidResetInit maxConcurrent
    step := GrpcRapidResetStepReverted }

/-- Operational disproof: `openStream -> rapidReset -> openStream` spawns 2 concurrent handlers
    under `maxConcurrent = 1` (`quotaBreached = true`), violating Tier-1 `RapidResetQuotaSafe`. -/
theorem h06_reverted_violates_spec :
    ¬ (∀ s, Reachable (grpcRapidResetSysReverted h06MaxConcurrent) s →
        RapidResetQuotaSafe s.activeHandlers s.maxConcurrent s.quotaBreached) := by
  intro hall
  have hr1 : Reachable (grpcRapidResetSysReverted h06MaxConcurrent)
      (grpcRapidResetOpenNext (grpcRapidResetInit h06MaxConcurrent)) :=
    Reachable.step (Reachable.init rfl)
      (GrpcRapidResetStepReverted.openStream (grpcRapidResetInit h06MaxConcurrent) (by decide))
  have hr2 : Reachable (grpcRapidResetSysReverted h06MaxConcurrent)
      { activeTransportStreams := 0, activeHandlers := 1, maxConcurrent := h06MaxConcurrent, quotaBreached := false } :=
    Reachable.step hr1 (GrpcRapidResetStepReverted.rapidReset _ (by decide))
  have hr3 : Reachable (grpcRapidResetSysReverted h06MaxConcurrent)
      (grpcRapidResetOpenNext
        { activeTransportStreams := 0, activeHandlers := 1, maxConcurrent := h06MaxConcurrent, quotaBreached := false }) :=
    Reachable.step hr2 (GrpcRapidResetStepReverted.openStream _ (by decide))
  have hsafe := hall _ hr3
  have hbreach := hsafe.1
  cases hbreach

end GrpcGoCodeCert.BugInjection.Historical.H06
