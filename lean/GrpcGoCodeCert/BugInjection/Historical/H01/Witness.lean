/-
  H01 (`CVE-2026-33186` / `GHSA-p77j-4mvh-x3m3`): Witness inputs for `:path` leading-slash authz bypass.
-/
import GrpcGoCodeCert.Spec.AuthzRoutingSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H01

/-- Canonical valid gRPC `:path` `"/svc/m"` (`[47, 115, 118, 99, 47, 109]`). -/
def h01ValidPath : List Nat := [47, 115, 118, 99, 47, 109]

/-- Malformed `:path` omitting leading `'/'`: `"svc/m"` (`[115, 118, 99, 47, 109]`). -/
def h01AttackPath : List Nat := [115, 118, 99, 47, 109]

end GrpcGoCodeCert.BugInjection.Historical.H01
