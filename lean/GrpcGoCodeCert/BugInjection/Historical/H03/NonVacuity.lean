/-
  H03 (`CVE-2026-84304`): Non-vacuity proofs for clean `recvBuffer.compactBacklogLocked`.
-/
import GrpcGoCodeCert.BugInjection.Historical.H03.Witness
import GrpcGoCodeCert.Proofs.TransportFlowProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H03

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs
open ConstellationCore.Protocol

theorem h03_clean_large_frame_resets_suffix :
    (grpcRecvBufPutClean grpcRecvBufInit h03LargeFrameLen).uncompactedLen = 0 := rfl

theorem h03_clean_step_1025_compacts :
    let pre1024 : GrpcRecvBufState :=
      { backlogLen := 1024, uncompactedLen := 1024, uncompactedBytes := 1024, unboundedObserved := false }
    let post := grpcRecvBufPutClean pre1024 h03TinyFrameLen
    post.backlogLen = 1 ∧ post.uncompactedLen = 0 ∧ post.unboundedObserved = false :=
  ⟨rfl, rfl, rfl⟩

theorem h03_clean_init_reachable_bounded :
    RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
      grpcRecvBufInit.uncompactedLen grpcRecvBufInit.uncompactedBytes grpcRecvBufInit.unboundedObserved :=
  h03_recvBufSys_all_reachable_bounded grpcRecvBufInit (Reachable.init rfl)

end GrpcGoCodeCert.BugInjection.Historical.H03
