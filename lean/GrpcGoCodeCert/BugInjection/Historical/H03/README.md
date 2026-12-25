# H03 (CVE-2026-84304)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `internal/transport/transport.go`
- **Revert Patch:** `patches/H03.diff` (LF SHA-256: `016051a251986acfbecebb144bd07234ea6dc98eec9805e86171ac528ec6ba4b`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H03/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H03_DATA_FRAGMENT_COMPACTION_OOM`

Revert recvBuffer.compactBacklogLocked invocation in (*recvBuffer).put (internal/transport/transport.go:140) exposing fragmented 1-byte HTTP/2 DATA frame heap exhaustion.
