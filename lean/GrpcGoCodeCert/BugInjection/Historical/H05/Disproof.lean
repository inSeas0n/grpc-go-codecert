/-
  H05 (`GHSA-c8wq-grc8-qgrw`): Operational `TransSys` disproof of pre-patch `http2Server.operateHeaders`
  missing deferred `s.cancel()` on `InTapHandle` rejection (`internal/transport/http2_server.go:544-549`).
-/
import GrpcGoCodeCert.BugInjection.Historical.H05.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H05

open GrpcGoCodeCert.Spec
open ConstellationCore.Protocol

/-- Operational reverted step relation: omits deferred `s.cancel()` (`deferCancelRan = false`)
    on unregistered `tapReject` / `ctxDoneEarly` exits, using the exact same `grpcTapUnregisteredExit`
    observer as clean `GrpcTapStep`. -/
inductive GrpcTapStepReverted : GrpcTapState → GrpcTapState → Prop where
  | tapReject (s : GrpcTapState) (hasTimeout : Bool) :
      GrpcTapStepReverted s (grpcTapUnregisteredExit s hasTimeout false)
  | ctxDoneEarly (s : GrpcTapState) (hasTimeout : Bool) :
      GrpcTapStepReverted s (grpcTapUnregisteredExit s hasTimeout false)
  | registerStream (s : GrpcTapState) (hlt : s.activeStreams < s.maxStreams) :
      GrpcTapStepReverted s
        { activeStreams := s.activeStreams + 1, maxStreams := s.maxStreams, leakedTimers := s.leakedTimers }

/-- Operational reverted `ConstellationCore.Protocol.TransSys`. -/
def grpcTapSysReverted (maxStreams : Nat) : TransSys GrpcTapState :=
  { init := fun s => s = grpcTapInit maxStreams
    step := GrpcTapStepReverted }

/-- Operational disproof: reverted `operateHeaders` leaks a deadline timer (`leakedTimers = 1`)
    in a single `InTapHandle` rejection step, violating Tier-1 `TapStreamLifecycleSafe`. -/
theorem h05_reverted_violates_spec :
    ¬ (∀ s, Reachable (grpcTapSysReverted h05MaxStreams) s →
        TapStreamLifecycleSafe s.leakedTimers s.activeStreams s.maxStreams) := by
  intro hall
  have hstep : Reachable (grpcTapSysReverted h05MaxStreams)
      (grpcTapUnregisteredExit (grpcTapInit h05MaxStreams) h05HasTimeout false) :=
    Reachable.step (Reachable.init rfl) (GrpcTapStepReverted.tapReject (grpcTapInit h05MaxStreams) h05HasTimeout)
  have hsafe := hall _ hstep
  have hleak := hsafe.1
  cases hleak

/-- Second-clause disproof: `InTapHandle` returning an already-done context also leaks a timer when `defer cancel` is reverted. -/
theorem h05_reverted_violates_done_ctx_clause :
    grpcTapOutcomeSafe 0 h05MaxStreams h05HasTimeout false true false = false := rfl

end GrpcGoCodeCert.BugInjection.Historical.H05
