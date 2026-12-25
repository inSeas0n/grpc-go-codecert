/-
  M01 (`MaxRecvMsgSize` boundary mutant): Disproof of mutated `rpc_util.go:795` slackening
  `int(length) > maxReceiveMessageSize` to `int(length) > maxReceiveMessageSize + 1024`.
-/
import GrpcGoCodeCert.BugInjection.Mutants.M01.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Mutants.M01

open GrpcGoCodeCert.Spec
open ConstellationCore.WireJson

/-- Mutated `(*parser).recvMsg` header check allowing `maxLimit + 1024` bytes. -/
def grpcRecvMsgHeaderValidMutated (hdr : List Nat) (maxLimit : Nat) : Bool :=
  match hdr with
  | flag :: rest =>
    decide (hdr.length = 5) &&
    (decide (flag = 0) || decide (flag = 1)) &&
    match readBE32 rest with
    | none => false
    | some len => decide (len ≤ maxLimit + 1024)
  | [] => false

theorem m01_mutated_accepts_oversized :
    grpcRecvMsgHeaderValidMutated m01OversizedHdr m01MaxLimit = true := rfl

/-- Disproof: mutated `MaxRecvMsgSize` check violates Tier-1 `MaxRecvMsgSizeSafe`. -/
theorem m01_mutated_violates_spec :
    ¬ MaxRecvMsgSizeSafe m01OversizedHdr m01MaxLimit
        (grpcRecvMsgHeaderValidMutated m01OversizedHdr m01MaxLimit) := by
  intro hsafe
  have hex := hsafe m01_mutated_accepts_oversized
  cases hex with
  | intro flag h1 =>
    cases h1 with
    | intro len h2 =>
      have hbe : some 1025 = some len := h2.2.2.2.1
      have hlen : 1025 = len := Option.some.inj hbe
      have hle : len ≤ m01MaxLimit := h2.2.2.2.2
      rw [← hlen] at hle
      exact Nat.not_lt_of_ge hle (by decide : m01MaxLimit < 1025)

end GrpcGoCodeCert.BugInjection.Mutants.M01
