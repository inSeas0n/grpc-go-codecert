# M01 (GRPC-GO-MUTANT-M01-MAX-RECV-MSG-SIZE)

- **Upstream:** `https://github.com/grpc/grpc-go` (`v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
- **Target Files:** `rpc_util.go`
- **Revert Patch:** `patches/M01.diff` (LF SHA-256: `dca33d4bc63785ae3249c380c98dcb40a9b98819e190f77cb25395d6be8f602a`)
- **Lean Disproof:** `GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec` (`lean/GrpcGoCodeCert/BugInjection/Mutants/M01/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS`

Mutate (*parser).recvMsg length check (rpc_util.go:795) to slacken maxReceiveMessageSize by +1024 bytes, bypassing MaxRecvMsgSize enforcement.
