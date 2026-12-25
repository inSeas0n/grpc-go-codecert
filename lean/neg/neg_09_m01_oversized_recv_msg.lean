-- Negative Control 09: M01 (`MaxRecvMsgSize`) oversized 1025-byte message must NOT pass a 1024-byte limit.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Mutants.M01

theorem neg_09_m01_oversized_msg_accepted :
    grpcRecvMsgHeaderValid m01OversizedHdr m01MaxLimit = true := by
  decide
