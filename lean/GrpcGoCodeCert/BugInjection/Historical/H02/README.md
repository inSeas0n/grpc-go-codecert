# H02 (CVE-2026-84303)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `internal/xds/httpfilter/rbac/rbac.go`, `internal/xds/matcher/matcher_header.go`
- **Revert Patch:** `patches/H02.diff` (LF SHA-256: `fd82f5ff6289b96dfa8a9d5674bc46411829d7b6a6c7c0ab40f6dad9dfbe0509`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H02/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H02_XDS_RBAC_MIXED_CASE_HEADER_BYPASS`

Revert ASCII lowercasing in normalizeHeaderMatcher (internal/xds/httpfilter/rbac/rbac.go) and NewHeaderExactMatcher (internal/xds/matcher/matcher_header.go) causing mixed-case xDS RBAC DENY bypass and gRFC A41 validation evasion.
