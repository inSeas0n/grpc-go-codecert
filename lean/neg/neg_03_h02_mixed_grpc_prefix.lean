-- Negative Control 03: H02 (`CVE-2026-84303`) mixed-case `"GRPC-s"` must NOT pass A41 validation.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H02

theorem neg_03_h02_mixed_grpc_prefix_accepted :
    (grpcNormalizeRbacHeader h02MixedGrpcKey).rejected = false := by
  decide
