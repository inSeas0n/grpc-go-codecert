# GrpcGoCodeCert Technical Report (`v1.0.1`)

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`)  
**Tooling & Proof Co-Engineering:** Gemini 4 Neon xHigh  
**Target Upstream:** [`grpc/grpc-go v1.86.0`](https://github.com/grpc/grpc-go/tree/v1.86.0) (commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, `Apache-2.0`)  
**Proof Assistant:** Pure-Init Lean `4.37.0` (`-DwarningAsError=true -Dwarn.sorry=true`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`)

## 1. Executive Summary

`GrpcGoCodeCert` formally models, proves, and empirically cross-checks **eight critical security invariants** in `grpc/grpc-go v1.86.0`: six publicly disclosed historical CVEs/GHSAs (`H01`–`H06`) and two wire/metadata boundary mutants (`M01`–`M02`). Every security property is anchored in a minimal Tier-1 specification (`lean/GrpcGoCodeCert/Spec/SecuritySpec.lean`, `32` LOC, `0.5027%` of project-owned LOC), proved universally in Pure-Init Lean `4.37.0` consuming vendored `ConstellationCore v1.5.0` across six verified pillars (`Protocol`, `ByteSec`, `CertComb`, `WireJson`, `PairwiseWitness`, `CryptoPrim`), falsified against explicit reverted/mutated models under `BugInjection/`, cross-checked across **112/112** balanced live Pure-Go (`CGO_ENABLED=0`) parity vectors (`agreement_rate = 1.0`, `pearson_r = 1.0`, ALPN `h2` TLS control passing), and validated via **8/8** isolated `TemporaryDirectory()` CVE-reintroduction runs (`PASS_BUG_CAUGHT`, `live_repo_unchanged: true`).

## 2. Verified Security Invariants (`H01`–`H06`, `M01`–`M02`)

1. **`H01` (`CVE-2026-33186` / `GHSA-p77j-4mvh-x3m3` — `:path` Leading-Slash Authorization Bypass):** `server.go:1565-1574` requires `strings.CutPrefix(stream.Method(), "/")` and a subsequent `'/'` separator before routing; `h01_validMethodPath_sound` proves `PathRoutingSafe`, and `h01_reverted_violates_spec` refutes pre-patch optional leading-slash stripping.
2. **`H02` (`CVE-2026-84303` / `GHSA-qc2q-p7wx-3px3` — xDS RBAC Mixed-Case Header Bypass):** `internal/xds/httpfilter/rbac/rbac.go:171-192` (`normalizeHeaderMatcher`) and `internal/xds/matcher/matcher_header.go:58-260` lowercase configured matcher keys, reject mixed-case `:scheme` and `grpc-*`, and alias `host` to `:authority`. `h02_normalizeRbacHeader_sound` proves `RbacHeaderNormSafe`; `H02/Disproof.lean` refutes both uppercase key retention and gRFC A41 `grpc-` evasion.
3. **`H03` (`CVE-2026-84304` / `GHSA-vp52-pcj8-j9qc` — HTTP/2 DATA Fragmentation OOM Bound):** `internal/transport/transport.go:56-199` (`recvBuffer.compactBacklogLocked`) coalesces fragmented low-utilization suffixes once $`u_{\text{len}} \cdot 56 + u_{\text{bytes}} > 58368`$. Modeled operationally as `ConstellationCore.Protocol.TransSys` (`grpcRecvBufSys`), `h03_recvBufSys_all_reachable_bounded` proves `RecvBufferHeapBounded` for all reachable states, while `h03_reverted_violates_spec` reaches an unbounded state after `1025` one-byte frames.
4. **`H04` (`CVE-2026-84445` / `GHSA-2v4p-qf9q-27wj` — Missing `:authority`/`Host` Panic Guard):** `internal/transport/http2_server.go:484-529` rejects duplicate `:authority`/`host` and aborts requests missing both headers (HTTP 400 / `codes.Internal`) prior to `internal/xds/server/routing.go:65-68` indexing `authority[0]`. Using `ConstellationCore.PairwiseWitness.checkAllNatPairs`, `h04_checkAuthorityHeaders_sound` proves `AuthorityHeaderSafe` and `h04_accepted_implies_xds_routing_safe`.
5. **`H05` (`GHSA-c8wq-grc8-qgrw` — `InTapHandle` Pre-Handler Rejection Context/Timer Leak):** `internal/transport/http2_server.go:541-605` installs a `streamRegistered` deferred `s.cancel()` guard so rejected pre-handler RPCs never leak `context.WithTimeout` timers. `h05_tapSys_all_reachable_safe` proves `leakedTimers = 0 ∧ activeStreams ≤ maxStreams` over `grpcTapSys`; `h05_reverted_violates_spec` proves a 1-step leak under reverted `operateHeaders`.
6. **`H06` (`CVE-2023-44487` / `GHSA-m425-mq94-257g` — HTTP/2 Rapid Reset Handler Quota):** `server.go:1092-1111` acquires/releases `streamQuota` (`atomicSemaphore`) per spawned RPC handler so `HEADERS` + `RST_STREAM` bursts cannot exceed `MaxConcurrentStreams`. `h06_rapidResetSys_all_reachable_safe` proves `RapidResetQuotaSafe` over `grpcRapidResetSys`; `h06_streamIdsValid_sound` proves strictly increasing odd client stream IDs via `PairwiseWitness`.
7. **`M01` (`MaxRecvMsgSize` Frame Length Boundary):** `rpc_util.go:783-797` parses the 5-byte `[flag, BE32(len)]` prefix and rejects `int(length) > maxReceiveMessageSize`. Using `ConstellationCore.WireJson.readBE32` / `writeBE32`, `m01_recvMsgHeaderValid_sound` proves `MaxRecvMsgSizeSafe`, with exact cliff acceptance (`1024 <= 1024`) and rejection (`1025 > 1024`).
8. **`M02` (`internal/metadata.ValidatePair` Printable ASCII & NUL/CRLF Guard):** `internal/metadata/metadata.go:89-144` enforces `[0-9a-z_-.]` keys and `[0x20..0x7E]` values for non-`-bin` headers. `m02_validatePair_sound` proves `MetadataHeaderSafe` and `m02_printable_implies_byteSec_safe` bridges directly to `ConstellationCore.ByteSec.noCrLfInject` and `noNullBytes`.

## 3. Per-Module Axiom Audit (`VerifyAxioms.lean`)

Every public project theorem (`74` total) is checked with `#guard_msgs (whitespace := lax) in #print axioms` under `-DwarningAsError=true -Dwarn.sorry=true`:

| Module / Bucket | Zero-Axiom `[]` | `[propext]` | Total Public |
|---|---:|---:|---:|
| `AuthzRoutingProofs` | 12 | 0 | 12 |
| `TransportFlowProofs` | 10 | 0 | 10 |
| `WireMetadataProofs` | 5 | 2 | 7 |
| `CompositionProofs` | 1 | 0 | 1 |
| `Historical` | 30 | 1 | 31 |
| `Mutants` | 13 | 0 | 13 |
| **Project Public Total** | **71** | **3** | **74** |

Across the full repository: `74` public + `14` private = `88` project-owned theorems, plus `305` vendored `ConstellationCore v1.5.0` theorems (`393` total positive theorems), `43` Palomar `Challenge.lean` axiom pins (`40 []` + `3 [propext]`), and `10/10` failing lowercase negative controls (`lean/neg/neg_01..10.lean`).

## 4. Dual-Layer Live Go Parity & Isolated TempDir CVE-Reintroduction

- **Live Parity (`112 / 112`, `agreement_rate = 1.0`, `pearson_r = 1.0`):** `70` exported Layer-1A vectors (`H01`, `H04`, `H05`, `H06`, `M01`) driven against real loopback `grpc.NewServer()` instances (plus an ALPN `h2` + HTTP/2 `SETTINGS` TLS 1.3 positive control using ephemeral stdlib ECDSA certificates) and `42` white-box Layer-1B vectors (`H02`, `H03`, `M02`) injected strictly inside disposable `TemporaryDirectory()` copies (`-tags grpc_go_whitebox -mod=readonly`).
- **CVE-Reintroduction (`8 / 8 PASS_BUG_CAUGHT`):** All 8 surgical LF patches (`patches/{H01..H06,M01,M02}.diff`) pass `git apply --check` against immutable `third_party/grpc-go`, pass clean baseline (`rc = 0`), fail deterministically when reverted inside disposable `TemporaryDirectory()` sandboxes with canonical `WITNESS_*` tokens (`0` compile-error mirages, `0` silent-pass mirages), and leave `third_party/grpc-go` byte-for-byte untouched (`live_repo_unchanged: true`).

## 5. References

1. gRPC Authors, *gRPC-Go v1.86.0* (software repository, Apache-2.0; `https://github.com/grpc/grpc-go/tree/v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`).
2. Leonardo de Moura and Sebastian Ullrich, *The Lean 4 Theorem Prover and Programming Language*, CADE 28, LNCS 12699, pp. 625–635, 2021 (`https://doi.org/10.1007/978-3-030-79876-5_37`).
3. M. Thomson and C. Benfield, *HTTP/2*, IETF RFC 9113, June 2022 (`https://www.rfc-editor.org/rfc/rfc9113`).
4. Eric Anderson and Ashitha Santhosh, *gRPC Proposal A41: xDS RBAC Support* (`https://github.com/grpc/proposal/blob/master/A41-xds-rbac.md`).
5. Patrick Hayden, *Robust Passive Quantum Memory in Three Dimensions, Part I: Thermal and Zero-Temperature Perturbative Stability*, arXiv:2611.21749, November 2026 (`https://arxiv.org/abs/2611.21749`; companion Lean 4 repository `https://github.com/pmhayden/passive-quantum-memory`).

*Independent research by Jordan D. Endres; not affiliated with Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, CNCF, or the gRPC Authors.*
