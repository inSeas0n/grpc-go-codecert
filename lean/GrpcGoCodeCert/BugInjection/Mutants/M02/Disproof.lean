/-
  M02 (`internal/metadata.ValidatePair` NUL/CRLF mutant): Disproof of mutated `hasNotPrintable`
  (`internal/metadata/metadata.go:93` dropping `msg[i] < 0x20` lower bound check).
-/
import GrpcGoCodeCert.BugInjection.Mutants.M02.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Mutants.M02

open GrpcGoCodeCert.Spec
open ConstellationCore.CertComb

/-- Mutated printable check dropping the `< 0x20` control-character bound (allows NUL, CR, LF). -/
def grpcIsPrintableAsciiMutated (b : Nat) : Bool :=
  decide (b ≤ 126)

/-- Mutated `ValidatePair` using `grpcIsPrintableAsciiMutated`. -/
def grpcValidatePairMutated (key val : List Nat) : Bool :=
  if !grpcValidateKey key then
    false
  else if grpcEndsWithBin key then
    true
  else
    checkAll grpcIsPrintableAsciiMutated val

theorem m02_mutated_accepts_crlf :
    grpcValidatePairMutated m02ValidKey m02CrLfVal = true := rfl

theorem m02_mutated_accepts_nul :
    grpcValidatePairMutated m02ValidKey m02NulVal = true := rfl

/-- Primary disproof: mutated `ValidatePair` accepts CRLF (`0x0D`/`0x0A`), violating `MetadataHeaderSafe`. -/
theorem m02_mutated_violates_spec :
    ¬ MetadataHeaderSafe m02ValidKey m02CrLfVal (grpcEndsWithBin m02ValidKey)
        (grpcValidatePairMutated m02ValidKey m02CrLfVal) := by
  intro hsafe
  have hbytes := (hsafe m02_mutated_accepts_crlf).2 rfl
  have h13 := hbytes 13 (List.Mem.tail 111 (List.Mem.tail 107 (List.Mem.head [10])))
  exact h13.2.2.2.2 rfl

/-- Second-clause disproof: mutated `ValidatePair` accepts NUL (`0x00`), violating `MetadataHeaderSafe`. -/
theorem m02_mutated_violates_nul_clause :
    ¬ MetadataHeaderSafe m02ValidKey m02NulVal (grpcEndsWithBin m02ValidKey)
        (grpcValidatePairMutated m02ValidKey m02NulVal) := by
  intro hsafe
  have hbytes := (hsafe m02_mutated_accepts_nul).2 rfl
  have h0 := hbytes 0 (List.Mem.tail 111 (List.Mem.tail 107 (List.Mem.head [])))
  exact h0.2.2.1 rfl

end GrpcGoCodeCert.BugInjection.Mutants.M02
