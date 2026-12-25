# H01 (CVE-2026-33186)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `server.go`
- **Revert Patch:** `patches/H01.diff` (LF SHA-256: `0ddf6886ff7dee90c8fd55b097d405238473383af3781931c8c7f5118888e830`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H01/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS`

Revert mandatory leading-'/' CutPrefix check in (*Server).handleStream (server.go:1565) allowing malformed :path authorization bypass.
