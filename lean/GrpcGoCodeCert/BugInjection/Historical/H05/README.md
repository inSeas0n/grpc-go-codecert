# H05 (GHSA-c8wq-grc8-qgrw)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `internal/transport/http2_server.go`
- **Revert Patch:** `patches/H05.diff` (LF SHA-256: `36bae6f70da99f6a731f6f71f36fac96cd69b4f3b24473c5175a58a04339d42c`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Historical/H05/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H05_INTAPHANDLE_CONTEXT_TIMER_LEAK`

Revert deferred s.cancel() cleanup for unregistered streams in http2Server.operateHeaders (internal/transport/http2_server.go:544-549) causing InTapHandle pre-handler rejection timer/memory retention DoS.
