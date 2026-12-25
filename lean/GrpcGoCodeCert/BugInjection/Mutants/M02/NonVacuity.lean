/-
  M02 (`internal/metadata.ValidatePair`): Non-vacuity proofs for clean metadata validation.
-/
import GrpcGoCodeCert.BugInjection.Mutants.M02.Witness
import GrpcGoCodeCert.Proofs.WireMetadataProofs

namespace GrpcGoCodeCert.BugInjection.Mutants.M02

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs

theorem m02_clean_accepts_valid_pair :
    grpcValidatePair m02ValidKey m02ValidVal = true := rfl

theorem m02_clean_rejects_crlf_val :
    grpcValidatePair m02ValidKey m02CrLfVal = false := rfl

theorem m02_clean_rejects_nul_val :
    grpcValidatePair m02ValidKey m02NulVal = false := rfl

theorem m02_clean_satisfies_spec_on_crlf :
    MetadataHeaderSafe m02ValidKey m02CrLfVal (grpcEndsWithBin m02ValidKey)
      (grpcValidatePair m02ValidKey m02CrLfVal) :=
  m02_validatePair_sound m02ValidKey m02CrLfVal

end GrpcGoCodeCert.BugInjection.Mutants.M02
