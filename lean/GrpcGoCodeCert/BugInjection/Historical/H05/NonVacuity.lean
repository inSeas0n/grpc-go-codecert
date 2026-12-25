/-
  H05 (`GHSA-c8wq-grc8-qgrw`): Non-vacuity proofs for clean `InTapHandle` deferred context cancel.
-/
import GrpcGoCodeCert.BugInjection.Historical.H05.Witness
import GrpcGoCodeCert.Proofs.TransportFlowProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H05

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs
open ConstellationCore.Protocol

theorem h05_clean_register_reachable_safe :
    let s1 : GrpcTapState := { activeStreams := 1, maxStreams := h05MaxStreams, leakedTimers := 0 }
    Reachable (grpcTapSys h05MaxStreams) s1 ∧
    TapStreamLifecycleSafe s1.leakedTimers s1.activeStreams s1.maxStreams :=
  ⟨Reachable.step (Reachable.init rfl) (GrpcTapStep.registerStream (grpcTapInit h05MaxStreams) (by decide)),
   ⟨rfl, by decide⟩⟩

theorem h05_clean_tap_reject_zero_leaks :
    TapStreamLifecycleSafe
      (grpcTapUnregisteredExit (grpcTapInit h05MaxStreams) h05HasTimeout true).leakedTimers
      (grpcTapUnregisteredExit (grpcTapInit h05MaxStreams) h05HasTimeout true).activeStreams
      (grpcTapUnregisteredExit (grpcTapInit h05MaxStreams) h05HasTimeout true).maxStreams :=
  h05_tapSys_all_reachable_safe h05MaxStreams _
    (Reachable.step (Reachable.init rfl) (GrpcTapStep.tapReject (grpcTapInit h05MaxStreams) h05HasTimeout))

end GrpcGoCodeCert.BugInjection.Historical.H05
