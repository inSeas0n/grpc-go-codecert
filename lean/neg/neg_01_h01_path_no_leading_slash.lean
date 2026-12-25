-- Negative Control 01: H01 (`CVE-2026-33186`) `:path` without leading '/' must NOT be accepted.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H01

theorem neg_01_h01_no_slash_accepted :
    grpcValidMethodPath h01AttackPath = true := by
  decide
