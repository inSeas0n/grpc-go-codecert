-- Negative Control 10: M02 (`internal/metadata.ValidatePair`) CRLF metadata value must NOT be accepted.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Mutants.M02

theorem neg_10_m02_crlf_metadata_accepted :
    grpcValidatePair m02ValidKey m02CrLfVal = true := by
  decide
