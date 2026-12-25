/-
  M02 (`internal/metadata.ValidatePair` NUL/CRLF mutant): Witness inputs.
-/
import GrpcGoCodeCert.Spec.WireMetadataSpec

namespace GrpcGoCodeCert.BugInjection.Mutants.M02

/-- Valid non-binary metadata key `"x-trace-id"`. -/
def m02ValidKey : List Nat := [120, 45, 116, 114, 97, 99, 101, 45, 105, 100]

/-- Valid printable ASCII metadata value `"req-42"`. -/
def m02ValidVal : List Nat := [114, 101, 113, 45, 52, 50]

/-- CRLF-injected metadata value `"ok\r\n"`. -/
def m02CrLfVal : List Nat := [111, 107, 13, 10]

/-- NUL-injected metadata value `"ok\x00"`. -/
def m02NulVal : List Nat := [111, 107, 0]

end GrpcGoCodeCert.BugInjection.Mutants.M02
