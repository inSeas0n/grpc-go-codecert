-- Negative Control 06: H04 duplicate `:authority` headers must NOT be accepted (gRFC A41).
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec

theorem neg_06_h04_duplicate_authority_accepted :
    (grpcCheckAuthorityHeaders [GRPC_TAG_AUTHORITY, GRPC_TAG_AUTHORITY]).accepted = true := by
  decide
