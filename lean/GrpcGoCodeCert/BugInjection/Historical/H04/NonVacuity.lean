/-
  H04 (`CVE-2026-84445`): Non-vacuity proofs for clean `:authority`/`host` validation.
-/
import GrpcGoCodeCert.BugInjection.Historical.H04.Witness
import GrpcGoCodeCert.Proofs.AuthzRoutingProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H04

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs

theorem h04_clean_accepts_authority :
    (grpcCheckAuthorityHeaders h04ValidAuthTags).accepted = true := rfl

theorem h04_clean_accepts_host_rename :
    grpcCheckAuthorityHeaders h04ValidHostTags =
      { accepted := true, effAuthCount := 1, effHostCount := 0 } := rfl

theorem h04_clean_rejects_missing_both :
    (grpcCheckAuthorityHeaders h04MissingBothTags).accepted = false := rfl

theorem h04_clean_satisfies_spec_on_missing_both :
    AuthorityHeaderSafe
      (grpcCountTag GRPC_TAG_AUTHORITY h04MissingBothTags)
      (grpcCountTag GRPC_TAG_HOST h04MissingBothTags)
      (grpcCheckAuthorityHeaders h04MissingBothTags).effAuthCount
      (grpcCheckAuthorityHeaders h04MissingBothTags).effHostCount
      (grpcCheckAuthorityHeaders h04MissingBothTags).accepted :=
  h04_checkAuthorityHeaders_sound h04MissingBothTags

end GrpcGoCodeCert.BugInjection.Historical.H04
