/-
  H02 (`CVE-2026-84303`): Non-vacuity proofs for clean xDS RBAC header lowercasing & A41 validation.
-/
import GrpcGoCodeCert.BugInjection.Historical.H02.Witness
import GrpcGoCodeCert.Proofs.AuthzRoutingProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H02

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs

theorem h02_clean_normalizes_mixed_role :
    grpcNormalizeRbacHeader h02MixedRoleKey =
      { rejected := false, normKey := h02LowerRoleKey } := rfl

theorem h02_clean_rejects_mixed_grpc_prefix :
    (grpcNormalizeRbacHeader h02MixedGrpcKey).rejected = true := rfl

theorem h02_clean_deny_blocks_mixed_role :
    grpcRbacDenyPolicyAllows h02MixedRoleKey h02LowerRoleKey h02AdminVal h02AdminVal = false := rfl

theorem h02_clean_satisfies_spec_on_mixed_role :
    RbacHeaderNormSafe (grpcLowerBytes h02MixedRoleKey)
      (grpcNormalizeRbacHeader h02MixedRoleKey).normKey
      (grpcNormalizeRbacHeader h02MixedRoleKey).rejected :=
  h02_normalizeRbacHeader_sound h02MixedRoleKey

end GrpcGoCodeCert.BugInjection.Historical.H02
