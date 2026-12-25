-- Negative Control 05: H04 (`CVE-2026-84445`) missing both `:authority` and `host` must NOT be accepted.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H04

theorem neg_05_h04_missing_authority_accepted :
    (grpcCheckAuthorityHeaders h04MissingBothTags).accepted = true := by
  decide
