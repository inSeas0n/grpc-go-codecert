# M02 (GRPC-GO-MUTANT-M02-METADATA-NUL-CRLF)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `internal/metadata/metadata.go`
- **Revert Patch:** `patches/M02.diff` (LF SHA-256: `41308142bfd3ea14a2c060ede012fa6e38c246d93dfb1c3c82376c290ca34ad5`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Mutants/M02/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_M02_METADATA_NUL_CRLF_VALIDATION_BYPASS`

Mutate hasNotPrintable (internal/metadata/metadata.go:93) to drop the < 0x20 lower bound, allowing NUL (0x00), CR (0x0D), LF (0x0A), and TAB control bytes through ValidatePair.
