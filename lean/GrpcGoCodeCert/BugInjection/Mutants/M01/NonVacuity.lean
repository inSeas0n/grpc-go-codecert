/-
  M01 (`MaxRecvMsgSize`): Non-vacuity proofs for clean `grpcRecvMsgHeaderValid`.
-/
import GrpcGoCodeCert.BugInjection.Mutants.M01.Witness
import GrpcGoCodeCert.Proofs.WireMetadataProofs

namespace GrpcGoCodeCert.BugInjection.Mutants.M01

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs

theorem m01_clean_accepts_exact_boundary :
    grpcRecvMsgHeaderValid m01ExactBoundaryHdr m01MaxLimit = true := rfl

theorem m01_clean_rejects_oversized :
    grpcRecvMsgHeaderValid m01OversizedHdr m01MaxLimit = false := rfl

theorem m01_clean_satisfies_spec_on_oversized :
    MaxRecvMsgSizeSafe m01OversizedHdr m01MaxLimit (grpcRecvMsgHeaderValid m01OversizedHdr m01MaxLimit) :=
  m01_recvMsgHeaderValid_sound m01OversizedHdr m01MaxLimit

end GrpcGoCodeCert.BugInjection.Mutants.M01
