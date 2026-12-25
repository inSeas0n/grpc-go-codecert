/-
  GrpcGoCodeCert — Master End-to-End Universal Composition Proof (H01-H06, M01-M02)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import GrpcGoCodeCert.Proofs.AuthzRoutingProofs
import GrpcGoCodeCert.Proofs.TransportFlowProofs
import GrpcGoCodeCert.Proofs.WireMetadataProofs

namespace GrpcGoCodeCert.Proofs

open GrpcGoCodeCert.Spec
open ConstellationCore.Protocol

/-- End-to-end universally quantified master security theorem combining all 8 verified
    `grpc/grpc-go v1.86.0` invariants (`H01`-`H06` historical CVEs/GHSAs + `M01`-`M02` mutants). -/
theorem master_grpc_go_v1860_security_safe
    (pathBytes rawRbacKey : List Nat)
    (authTags : List Nat)
    (sBuf : GrpcRecvBufState) (hBuf : Reachable grpcRecvBufSys sBuf)
    (maxTapStreams : Nat) (sTap : GrpcTapState) (hTap : Reachable (grpcTapSys maxTapStreams) sTap)
    (maxConcurrent : Nat) (sRR : GrpcRapidResetState) (hRR : Reachable (grpcRapidResetSys maxConcurrent) sRR)
    (frameHdr : List Nat) (maxMsgLimit : Nat)
    (mdKey mdVal : List Nat) :
    PathRoutingSafe pathBytes (grpcValidMethodPath pathBytes) ∧
    RbacHeaderNormSafe (grpcLowerBytes rawRbacKey)
      (grpcNormalizeRbacHeader rawRbacKey).normKey
      (grpcNormalizeRbacHeader rawRbacKey).rejected ∧
    RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
      sBuf.uncompactedLen sBuf.uncompactedBytes sBuf.unboundedObserved ∧
    AuthorityHeaderSafe
      (grpcCountTag GRPC_TAG_AUTHORITY authTags)
      (grpcCountTag GRPC_TAG_HOST authTags)
      (grpcCheckAuthorityHeaders authTags).effAuthCount
      (grpcCheckAuthorityHeaders authTags).effHostCount
      (grpcCheckAuthorityHeaders authTags).accepted ∧
    TapStreamLifecycleSafe sTap.leakedTimers sTap.activeStreams sTap.maxStreams ∧
    RapidResetQuotaSafe sRR.activeHandlers sRR.maxConcurrent sRR.quotaBreached ∧
    MaxRecvMsgSizeSafe frameHdr maxMsgLimit (grpcRecvMsgHeaderValid frameHdr maxMsgLimit) ∧
    MetadataHeaderSafe mdKey mdVal (grpcEndsWithBin mdKey) (grpcValidatePair mdKey mdVal) :=
  ⟨h01_validMethodPath_sound pathBytes,
   h02_normalizeRbacHeader_sound rawRbacKey,
   h03_recvBufSys_all_reachable_bounded sBuf hBuf,
   h04_checkAuthorityHeaders_sound authTags,
   h05_tapSys_all_reachable_safe maxTapStreams sTap hTap,
   h06_rapidResetSys_all_reachable_safe maxConcurrent sRR hRR,
   m01_recvMsgHeaderValid_sound frameHdr maxMsgLimit,
   m02_validatePair_sound mdKey mdVal⟩

end GrpcGoCodeCert.Proofs
