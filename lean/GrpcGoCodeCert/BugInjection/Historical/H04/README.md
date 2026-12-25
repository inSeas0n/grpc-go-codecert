# H04 (CVE-2026-84445)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `internal/transport/http2_server.go`, `internal/xds/server/routing.go`
- **Revert Patch:** `patches/H04.diff` (LF SHA-256: `455ede205ae6ffab2bb88058591223e13e0d2499d51222bde37612530ea83a09`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H04/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED`

Revert missing :authority/Host early abort (internal/transport/http2_server.go:524-529) and defensive empty-authority guard in RouteAndProcess (internal/xds/server/routing.go:65-68).
