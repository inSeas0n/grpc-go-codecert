/-
  H02 (`CVE-2026-84303` / `GHSA-qc2q-p7wx-3px3`): Witness inputs for xDS RBAC mixed-case header bypass.
-/
import GrpcGoCodeCert.Spec.AuthzRoutingSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H02

/-- Canonical lowercase header key `"x-role"`. -/
def h02LowerRoleKey : List Nat := [120, 45, 114, 111, 108, 101]

/-- Mixed-case policy header key `"X-Role"`. -/
def h02MixedRoleKey : List Nat := [88, 45, 82, 111, 108, 101]

/-- Mixed-case forbidden header key `"GRPC-Secret"` (A41 prohibits `grpc-*`). -/
def h02MixedGrpcKey : List Nat := [71, 82, 80, 67, 45, 115]

/-- Header value `"admin"`. -/
def h02AdminVal : List Nat := [97, 100, 109, 105, 110]

end GrpcGoCodeCert.BugInjection.Historical.H02
