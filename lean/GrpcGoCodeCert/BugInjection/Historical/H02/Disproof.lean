/-
  H02 (`CVE-2026-84303` / `GHSA-qc2q-p7wx-3px3`): Disproof of pre-patch case-sensitive xDS RBAC
  header matching (`internal/xds/httpfilter/rbac/rbac.go` & `internal/xds/matcher/matcher_header.go`).
-/
import GrpcGoCodeCert.BugInjection.Historical.H02.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H02

open GrpcGoCodeCert.Spec
open ConstellationCore.ByteSec

/-- Reverted pre-CVE-2026-84303 header normalizer: omits `strings.ToLower(name)`. -/
def grpcNormalizeRbacHeaderReverted (rawKey : List Nat) : GrpcRbacNormResult :=
  if grpcBytesEq rawKey grpcSchemeBytes then
    { rejected := true, normKey := rawKey }
  else if isPrefixOf grpcPrefixBytes rawKey then
    { rejected := true, normKey := rawKey }
  else if grpcBytesEq rawKey grpcHostBytes then
    { rejected := false, normKey := grpcAuthorityBytes }
  else
    { rejected := false, normKey := rawKey }

/-- Reverted DENY policy evaluator using un-lowercased policy key against lowercase incoming HTTP/2 metadata. -/
def grpcRbacDenyPolicyAllowsReverted (rawPolicyKey incomingLowerKey policyVal incomingVal : List Nat) : Bool :=
  let norm := grpcNormalizeRbacHeaderReverted rawPolicyKey
  if norm.rejected then
    false
  else if grpcBytesEq norm.normKey incomingLowerKey then
    !(grpcBytesEq incomingVal policyVal)
  else
    true

/-- Primary disproof: reverted normalizer leaves uppercase bytes in `"X-Role"`, violating `RbacHeaderNormSafe`. -/
theorem h02_reverted_violates_spec :
    ¬ RbacHeaderNormSafe (grpcLowerBytes h02MixedRoleKey)
        (grpcNormalizeRbacHeaderReverted h02MixedRoleKey).normKey
        (grpcNormalizeRbacHeaderReverted h02MixedRoleKey).rejected := by
  intro hsafe
  have hnoUpper := (hsafe.2 rfl).1 88 (List.Mem.head [45, 82, 111, 108, 101])
  exact hnoUpper (by decide)

/-- Second-clause disproof: reverted normalizer fails to reject mixed-case `"GRPC-s"` (A41 evasion). -/
theorem h02_reverted_violates_a41_grpc_prefix_clause :
    ¬ RbacHeaderNormSafe (grpcLowerBytes h02MixedGrpcKey)
        (grpcNormalizeRbacHeaderReverted h02MixedGrpcKey).normKey
        (grpcNormalizeRbacHeaderReverted h02MixedGrpcKey).rejected := by
  intro hsafe
  have hrej : (grpcNormalizeRbacHeaderReverted h02MixedGrpcKey).rejected = true :=
    hsafe.1 (Or.inr rfl)
  cases hrej

/-- End-to-end DENY bypass witness: reverted matcher allows denied request carrying `"x-role": "admin"`. -/
theorem h02_reverted_allows_denied_mixed_case_rpc :
    grpcRbacDenyPolicyAllowsReverted h02MixedRoleKey h02LowerRoleKey h02AdminVal h02AdminVal = true := rfl

end GrpcGoCodeCert.BugInjection.Historical.H02
