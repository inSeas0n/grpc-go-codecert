/-
  M01 (`MaxRecvMsgSize` boundary mutant): Witness inputs for `(*parser).recvMsg` (`rpc_util.go:795`).
-/
import GrpcGoCodeCert.Spec.WireMetadataSpec

namespace GrpcGoCodeCert.BugInjection.Mutants.M01

open GrpcGoCodeCert.Spec

/-- Configured server `MaxRecvMsgSize` limit (`1024` bytes). -/
def m01MaxLimit : Nat := 1024

/-- Exact-boundary valid 5-byte gRPC frame header (`len = 1024 == maxLimit`). -/
def m01ExactBoundaryHdr : List Nat := grpcBuildFrameHeader 0 1024

/-- Oversized 5-byte gRPC frame header (`len = 1025 == maxLimit + 1`). -/
def m01OversizedHdr : List Nat := grpcBuildFrameHeader 0 1025

end GrpcGoCodeCert.BugInjection.Mutants.M01
