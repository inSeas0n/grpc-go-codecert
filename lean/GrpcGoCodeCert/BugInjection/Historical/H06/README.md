# H06 (CVE-2023-44487)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `server.go`
- **Revert Patch:** `patches/H06.diff` (LF SHA-256: `c7eafd6d58ceafb2d257137dbc4ab690227d94c0d49a8fb7d2dde952b4bab1ee`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H06/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS`

Revert streamQuota (atomicSemaphore) acquire/release in (*Server).serveStreams (server.go:1092-1097) allowing HTTP/2 Rapid Reset RST_STREAM bursts to exceed MaxConcurrentStreams handler goroutines.
