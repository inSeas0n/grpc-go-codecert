-- Negative Control 04: H03 (`CVE-2026-84304`) 1025 one-byte DATA fragments must trigger compaction.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec

theorem neg_04_h03_fragmented_1025_uncompacted :
    grpcShouldCompactBacklog 1025 1025 = false := by
  decide
