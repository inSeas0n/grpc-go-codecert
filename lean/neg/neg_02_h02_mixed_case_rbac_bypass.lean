-- Negative Control 02: H02 (`CVE-2026-84303`) mixed-case DENY rule `"X-Role"` must NOT allow `"x-role": "admin"`.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H02

theorem neg_02_h02_mixed_case_deny_bypassed :
    grpcRbacDenyPolicyAllows h02MixedRoleKey h02LowerRoleKey h02AdminVal h02AdminVal = true := by
  decide
