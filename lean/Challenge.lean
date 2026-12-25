/-
  GrpcGoCodeCert — Palomar Multi-Kernel Challenge (`comparator.json["challenge_file"]`)
  Mirrors all 43 headline soundness, boundary, operational reachability, and BugInjection
  disproof theorems with strict `#guard_msgs (whitespace := lax)` axiom pins.
-/
import GrpcGoCodeCert

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs
open ConstellationCore.Protocol

-- Headline Soundness & Boundary Theorems
example (path : List Nat) : PathRoutingSafe path (grpcValidMethodPath path) :=
  h01_validMethodPath_sound path

example (rawKey : List Nat) :
    RbacHeaderNormSafe (grpcLowerBytes rawKey)
      (grpcNormalizeRbacHeader rawKey).normKey
      (grpcNormalizeRbacHeader rawKey).rejected :=
  h02_normalizeRbacHeader_sound rawKey

example : ∀ s, Reachable grpcRecvBufSys s →
    RecvBufferHeapBounded GRPC_COMPACTION_THRESHOLD
      s.uncompactedLen s.uncompactedBytes s.unboundedObserved :=
  h03_recvBufSys_all_reachable_bounded

example (tags : List Nat) :
    AuthorityHeaderSafe
      (grpcCountTag GRPC_TAG_AUTHORITY tags)
      (grpcCountTag GRPC_TAG_HOST tags)
      (grpcCheckAuthorityHeaders tags).effAuthCount
      (grpcCheckAuthorityHeaders tags).effHostCount
      (grpcCheckAuthorityHeaders tags).accepted :=
  h04_checkAuthorityHeaders_sound tags

example (maxStreams : Nat) : ∀ s, Reachable (grpcTapSys maxStreams) s →
    TapStreamLifecycleSafe s.leakedTimers s.activeStreams s.maxStreams :=
  h05_tapSys_all_reachable_safe maxStreams

example (maxConcurrent : Nat) : ∀ s, Reachable (grpcRapidResetSys maxConcurrent) s →
    RapidResetQuotaSafe s.activeHandlers s.maxConcurrent s.quotaBreached :=
  h06_rapidResetSys_all_reachable_safe maxConcurrent

example (hdr : List Nat) (maxLimit : Nat) :
    MaxRecvMsgSizeSafe hdr maxLimit (grpcRecvMsgHeaderValid hdr maxLimit) :=
  m01_recvMsgHeaderValid_sound hdr maxLimit

example (key val : List Nat) :
    MetadataHeaderSafe key val (grpcEndsWithBin key) (grpcValidatePair key val) :=
  m02_validatePair_sound key val

-- Palomar Axiom Pins (strictly 1:1 with comparator.json["theorem_names"])
/-- info: 'GrpcGoCodeCert.Proofs.h01_validMethodPath_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h01_validMethodPath_sound

/-- info: 'GrpcGoCodeCert.Proofs.h01_validMethodPath_rejects_no_leading_slash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h01_validMethodPath_rejects_no_leading_slash

/-- info: 'GrpcGoCodeCert.Proofs.h01_validMethodPath_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h01_validMethodPath_rejects_empty

/-- info: 'GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_sound

/-- info: 'GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rejects_mixed_scheme' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rejects_mixed_scheme

/-- info: 'GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rejects_mixed_grpc_prefix' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rejects_mixed_grpc_prefix

/-- info: 'GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rewrites_mixed_host' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h02_normalizeRbacHeader_rewrites_mixed_host

/-- info: 'GrpcGoCodeCert.Proofs.h02_denyPolicy_blocks_mixed_case_header' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h02_denyPolicy_blocks_mixed_case_header

/-- info: 'GrpcGoCodeCert.Proofs.h03_recvBufStep_preserves' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_recvBufStep_preserves

/-- info: 'GrpcGoCodeCert.Proofs.h03_recvBufSys_all_reachable_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_recvBufSys_all_reachable_bounded

/-- info: 'GrpcGoCodeCert.Proofs.h03_compaction_exact_cliff_1024_vs_1025' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_compaction_exact_cliff_1024_vs_1025

/-- info: 'GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_sound

/-- info: 'GrpcGoCodeCert.Proofs.h04_accepted_implies_xds_routing_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h04_accepted_implies_xds_routing_safe

/-- info: 'GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_rejects_missing_both' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_rejects_missing_both

/-- info: 'GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_rejects_dup_authority' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h04_checkAuthorityHeaders_rejects_dup_authority

/-- info: 'GrpcGoCodeCert.Proofs.h05_tapStep_preserves' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h05_tapStep_preserves

/-- info: 'GrpcGoCodeCert.Proofs.h05_tapSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h05_tapSys_all_reachable_safe

/-- info: 'GrpcGoCodeCert.Proofs.h05_tapOutcomeSafe_clean_defer_cancel' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h05_tapOutcomeSafe_clean_defer_cancel

/-- info: 'GrpcGoCodeCert.Proofs.h06_rapidResetStep_preserves' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h06_rapidResetStep_preserves

/-- info: 'GrpcGoCodeCert.Proofs.h06_rapidResetSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h06_rapidResetSys_all_reachable_safe

/-- info: 'GrpcGoCodeCert.Proofs.h06_streamIdsValid_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h06_streamIdsValid_sound

/-- info: 'GrpcGoCodeCert.Proofs.h06_rapidResetCanSpawn_blocks_at_quota' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h06_rapidResetCanSpawn_blocks_at_quota

/-- info: 'GrpcGoCodeCert.Proofs.m01_recvMsgHeaderValid_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m01_recvMsgHeaderValid_sound

/-- info: 'GrpcGoCodeCert.Proofs.m01_buildFrameHeader_admits_within_limit' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m01_buildFrameHeader_admits_within_limit

/-- info: 'GrpcGoCodeCert.Proofs.m01_buildFrameHeader_rejects_over_limit' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m01_buildFrameHeader_rejects_over_limit

/-- info: 'GrpcGoCodeCert.Proofs.m02_validatePair_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m02_validatePair_sound

/-- info: 'GrpcGoCodeCert.Proofs.m02_printable_implies_byteSec_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m02_printable_implies_byteSec_safe

/-- info: 'GrpcGoCodeCert.Proofs.m02_validateMD_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m02_validateMD_sound

/-- info: 'GrpcGoCodeCert.Proofs.m02_validatePair_rejects_crlf_and_nul' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.m02_validatePair_rejects_crlf_and_nul

/-- info: 'GrpcGoCodeCert.Proofs.master_grpc_go_v1860_security_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.master_grpc_go_v1860_security_safe

-- BugInjection Disproof Pins (13 theorems across H01-H06, M01-M02)
/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_a41_grpc_prefix_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_a41_grpc_prefix_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_allows_denied_mixed_case_rpc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_allows_denied_mixed_case_rpc

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_xds_routing_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_xds_routing_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_done_ctx_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_done_ctx_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_nul_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_nul_clause
