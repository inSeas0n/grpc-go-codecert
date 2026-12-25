/-
  GrpcGoCodeCert — Complete Public Theorem Axiom Audit (`<= {propext}`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx)
-/
import GrpcGoCodeCert

-- AuthzRoutingProofs (12 public theorems)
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

-- TransportFlowProofs (10 public theorems)
/-- info: 'GrpcGoCodeCert.Proofs.h03_recvBufStep_preserves' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_recvBufStep_preserves

/-- info: 'GrpcGoCodeCert.Proofs.h03_recvBufSys_all_reachable_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_recvBufSys_all_reachable_bounded

/-- info: 'GrpcGoCodeCert.Proofs.h03_compaction_exact_cliff_1024_vs_1025' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.h03_compaction_exact_cliff_1024_vs_1025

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

-- WireMetadataProofs (7 public theorems)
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

-- CompositionProofs (1 public theorem)
/-- info: 'GrpcGoCodeCert.Proofs.master_grpc_go_v1860_security_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.Proofs.master_grpc_go_v1860_security_safe

-- BugInjection NonVacuity & Disproofs
/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_accepts_valid_path' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_accepts_valid_path

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_rejects_attack_path' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_rejects_attack_path

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_clean_satisfies_spec_on_attack

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_accepts_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_accepts_attack

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_normalizes_mixed_role' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_normalizes_mixed_role

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_rejects_mixed_grpc_prefix' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_rejects_mixed_grpc_prefix

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_deny_blocks_mixed_role' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_deny_blocks_mixed_role

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_satisfies_spec_on_mixed_role' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_clean_satisfies_spec_on_mixed_role

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_a41_grpc_prefix_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_a41_grpc_prefix_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_allows_denied_mixed_case_rpc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_allows_denied_mixed_case_rpc

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_large_frame_resets_suffix' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_large_frame_resets_suffix

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_step_1025_compacts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_step_1025_compacts

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_init_reachable_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H03.h03_clean_init_reachable_bounded

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_accepts_authority' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_accepts_authority

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_accepts_host_rename' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_accepts_host_rename

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_rejects_missing_both' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_rejects_missing_both

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_satisfies_spec_on_missing_both' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_clean_satisfies_spec_on_missing_both

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_xds_routing_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_xds_routing_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_clean_register_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_clean_register_reachable_safe

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_clean_tap_reject_zero_leaks' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_clean_tap_reject_zero_leaks

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_done_ctx_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_done_ctx_clause

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_accepts_first_stream' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_accepts_first_stream

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_blocks_second_after_rapid_reset' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_blocks_second_after_rapid_reset

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_valid_stream_ids' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_valid_stream_ids

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_after_open_and_reset_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_clean_after_open_and_reset_safe

/-- info: 'GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_accepts_exact_boundary' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_accepts_exact_boundary

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_rejects_oversized' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_rejects_oversized

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_satisfies_spec_on_oversized' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_clean_satisfies_spec_on_oversized

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_accepts_oversized' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_accepts_oversized

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_accepts_valid_pair' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_accepts_valid_pair

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_crlf_val' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_crlf_val

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_nul_val' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_nul_val

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_satisfies_spec_on_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_clean_satisfies_spec_on_crlf

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_crlf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_crlf

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_nul' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_nul

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec

/-- info: 'GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_nul_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_nul_clause
