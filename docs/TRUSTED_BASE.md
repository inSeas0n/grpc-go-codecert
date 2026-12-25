# Trusted Computing Base & Modeling Boundaries (`GrpcGoCodeCert v1.0.1`)

## 1. Anti-Goodhart Dual-TCB Partition

`GrpcGoCodeCert` enforces the `<= 5.0%` Tier-1 specification budget strictly over **project-owned LOC** (Strata 1–4, excluding vendored `lean/Vendor/ConstellationCoreSingle.lean`), verified by both `scripts/trust_audit.py boundary` and the `anti_goodhart_vendor_excluded` negative unit test in `scripts/trust_audit.py self-test`.

### 4-Strata Project-Owned Accounting (`Vendor/` Excluded)

| Stratum | Scope | Code LOC | Share of Owned |
|---|---|---:|---:|
| **Stratum 1 (Tier-1 Spec)** | `lean/GrpcGoCodeCert/Spec/SecuritySpec.lean` | **32** | **0.5027%** (`<= 5.0%` PASS) |
| **Stratum 2 (Tier-2 Models)** | `AuthzRoutingSpec.lean` (89) + `TransportFlowSpec.lean` (140) + `WireMetadataSpec.lean` (47) | **276** | 4.3355% |
| **Stratum 3 (Disjoint Proofs)** | `Proofs/*.lean`, `BugInjection/**/*.lean`, `GrpcGoCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | **1,545** | 24.2696% |
| **Stratum 4 (Safe Host)** | Pure-Go harness (`1,480` LOC, `0` `"unsafe"`/`"C"`/`//go:linkname`) + Python scripts/tests (`3,033` LOC, `0` `eval`/`exec`/`ctypes`) | **4,513** | 70.8922% |
| **Project-Owned Total** | Exact partition sum (`32 + 276 + 1,545 + 4,513`) | **6,366** | **100.0000%** |

### 5-Strata Full-Repository Accounting (Including Vendored Canon)

| Component | Stripped LOC | Raw Lines | Notes |
|---|---:|---:|---|
| Strata 1–4 (Project-Owned) | 6,366 | — | `0.5027%` Tier-1 normative gate |
| **Stratum 5 (Vendored Canon)** | **4,109** | **5,019** | `lean/Vendor/ConstellationCoreSingle.lean` (`v1.5.0`, verbatim SHA-256 pinned) |
| **Full-Repo 5-Strata Total** | **10,475** | — | `0.3055%` Tier-1 informational only |

### Zero-Residual Reconciliation with `rc trust-audit boundary`

`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg` scans Lean (`38` files, `5,962` LOC) and Python excluding triple-quoted docstrings (`2,998` LOC) for `total_loc = 8,960` (`beta_audit = 0.0000%`, `sorry_count = 0`, `boundary_count = 0`). Reconciling against `scripts/trust_audit.py`:

$`8{,}960\ (\text{rc total\_loc}) + 35\ (\text{non-blank Python docstrings}) + 1{,}480\ (\text{Go safe-host LOC}) = 10{,}475\ (\text{full-repo 5-strata total})`$

Lean LOC delta: **`0`**. Python LOC delta: **`0`**. Total reconciliation residual: **`0`**.

## 2. Safe Host & Kernel Verification Boundaries

- **Pure-Init Lean 4.37.0 & Palomar 5-Kernel Replay:** All `74` public project theorems use strictly `<= {propext}` (`71 []` + `3 [propext]`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`). All `43` `Challenge.lean` theorems replay across `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron` (`KERNEL_PARANOID`). Both `lean/GrpcGoCodeCert/Spec/SecuritySpec.lean` and `lean/lakefile.toml` (`version = "1.0.0"`) are intentionally kept byte-frozen from `v1.0.0` so the Palomar `comparator_hash` (`525ab3183b6de1d2b74b327327557a468f9fd87072c8722e457821c17c40681e`) remains bit-exact across `v1.0.1` integrity hardening.
- **Pure-Go (`CGO_ENABLED=0`) Harness:** All `6` Go files under `harness/` contain `0` `"unsafe"` imports, `0` `"C"` (cgo) imports, and `0` `//go:linkname` directives (verified by the string-literal-aware Go lexer in `scripts/trust_audit.py`). Note that upstream `third_party/grpc-go/internal/transport/transport.go:56` uses `unsafe.Sizeof` strictly to compute the constant `recvMsgSize` on the host architecture (`56` bytes on 64-bit); no project-owned Go code imports `unsafe`.
- **Isolated TempDir Execution:** `third_party/grpc-go` is never mutated (`live_repo_unchanged: true`). All `8` patches (`patches/*.diff`) and `4` `//go:build grpc_go_whitebox` test files execute strictly inside disposable `TemporaryDirectory()` sandboxes with `CGO_ENABLED=0`, `GOWORK=off`, `GOPROXY=off`, `GOTOOLCHAIN=local`, and `-mod=readonly`.

## 3. Modeling Boundaries & Explicit Assumptions

1. **H01 (`server.go:1565-1574`):** Models exact leading-`'/'` `CutPrefix` and remaining-`'/'` `LastIndex` routing acceptance on raw `:path` bytes. Downstream service-table lookup (`s.services[service]`) and custom user interceptors are exercised live in Go (`UnknownServiceHandler` + `StreamInterceptor`), while Lean models the core `handleStream` `:path` gate.
2. **H02 (`internal/xds/httpfilter/rbac/rbac.go:171-192` & `matcher_header.go:58-70`):** Lean models ASCII case-folding (`A-Z` -> `a-z`), `:scheme`/`grpc-` rejection, `host` -> `:authority` aliasing, and exact header matching over HTTP/2 lowercase keys. Non-ASCII Unicode case folding is outside RFC 9113 HTTP/2 ASCII header-name syntax; regex/range/prefix matchers share the same `strings.ToLower` key-normalization path verified in `rbac.go`.
3. **H03 (`internal/transport/transport.go:56-199`):** Models 64-bit Go `recvMsgSize = 56` (`unsafe.Sizeof(recvMsg{}) + unsafe.Sizeof([]byte{})`) and `compactionThreshold = 1024 * 57 = 58368` with `envconfig.EnableReceiveBufferCompaction = true` (the `v1.86.0` default). 32-bit architectures have smaller `recvMsgSize` (`28`) and proportionally smaller `compactionThreshold`.
4. **H04 (`internal/transport/http2_server.go:484-529` & `internal/xds/server/routing.go:65-68`):** Models `:authority` and `host` multiplicity (`<= 1` each via `PairwiseWitness.checkAllNatPairs`), A41 rename/discard normalization, and missing-both rejection. Both `http2_server.go` (Hunk 1) and `routing.go` (Hunk 2) are exercised live in `TestWitnessH04_MissingAuthorityHostTransport` and `TestWhiteboxH04_XdsRoutingEmptyAuthorityGuard`.
5. **H05 (`internal/transport/http2_server.go:541-605`):** Models `http2Server.operateHeaders` unregistered early returns (`tapReject`, `ctxDoneEarly`, `overMaxStreams`) and deferred `s.cancel()` cleanup. `serverHandlerTransport` (`handler_server.go:536`) carries an analogous explicit `cancel()` on `InTapHandle` error; the live Go witness targets the primary HTTP/2 transport (`grpc.NewServer`).
6. **H06 (`server.go:1092-1111` & `http2_server.go:383, 560`):** Models `MaxConcurrentStreams` transport admission (`activeStreams`) together with `serveStreams`'s blocking `streamQuota` (`atomicSemaphore`) under arbitrary `RST_STREAM` rapid-reset interleavings, assuming finite configured `MaxConcurrentStreams` (`grpc.MaxConcurrentStreams(n)`).
7. **M01 (`rpc_util.go:783-797`):** Models uncompressed/compressed 5-byte length-prefixed gRPC frame headers (`flag ∈ {0, 1}`, `BE32(len) <= maxReceiveMessageSize`). Post-decompression size enforcement (`rpc_util.go:1004, 1034`) applies the same ceiling after decompression and is outside the `M01` mutant scope.
8. **M02 (`internal/metadata/metadata.go:89-144`):** Models `ValidateKey`, `ValidatePair`, and `Validate` (empty-key rejection, `:` pseudo-header bypass, `[0-9a-z_-.]` key alphabet, `-bin` binary suffix exemption, and `[0x20..0x7E]` printable ASCII value enforcement).
