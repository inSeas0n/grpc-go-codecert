<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="GrpcGoCodeCert v1.0.0 Verification Hero" src="assets/hero-light.svg" width="900">
</picture>

# GrpcGoCodeCert (`v1.0.0`)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25635936.svg)](https://doi.org/10.5281/zenodo.25635936)

Machine-checked **Pure-Init Lean 4.37.0** real-code formal verification of [`grpc/grpc-go v1.86.0`](https://github.com/grpc/grpc-go/tree/v1.86.0) (commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, `Apache-2.0`), covering **6 historical CVEs/GHSAs (`H01`–`H06`)** and **2 message/metadata boundary mutants (`M01`–`M02`)**, paired with **112/112 live Pure-Go (`CGO_ENABLED=0`) parity vectors (`r = 1.0`)**, **8/8 isolated TempDir CVE-reintroduction catches**, vendored **`ConstellationCore v1.5.0`** (`PIN_VERIFIED`, `0` duplicates), and **Palomar 5-kernel replay (`KERNEL_PARANOID`)**.

## Headline Verification Metrics

| Dimension | Verified Result | Artifact / Gate |
|---|---|---|
| **Upstream Pin** | `grpc/grpc-go v1.86.0` (`a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, `Apache-2.0`, 16 LF-pinned files) | [`artifacts/upstream_pin.json`](artifacts/upstream_pin.json) |
| **Pure-Init Lean 4.37.0 Tower** | **74** audited public project theorems (`71 []` + `3 [propext]`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) + `14` private (`88` project-owned; `393` w/ canon) | [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar Multi-Kernel Replay** | **5 / 5** kernels (`KERNEL_PARANOID`, **43** Challenge pins: `40 []` + `3 [propext]`, `8` headline `example` blocks, `10/10` negative controls refuted) | [`comparator.json`](comparator.json) · [`artifacts/paranoid_audit_receipt.json`](artifacts/paranoid_audit_receipt.json) |
| **Dual-Layer Pure-Go Parity** | **112 / 112** agreed (`56` accept + `56` reject, `70` exported + `42` white-box, `r = 1.0`, ALPN `h2` TLS control PASS, `0` inline stubs) | [`artifacts/go_parity_receipt.json`](artifacts/go_parity_receipt.json) |
| **Isolated TempDir CVE-Reintro** | **8 / 8 `PASS_BUG_CAUGHT`** (`H01`–`H06`, `M01`–`M02`), `live_repo_unchanged: true`, `0` mirages | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Anti-Goodhart Dual-TCB** | **0.5533%** Tier-1 project-owned (`32 / 5,783` LOC `<= 5.0%`, `Vendor/` excluded); **0.3235%** 5-strata (`32 / 9,892` LOC); `0` residual vs `rc` | [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) · [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) |
| **ConstellationCore v1.5.0 Canon** | Verbatim `ConstellationCoreSingle.lean` (`a48bb7a`, 6 pillars consumed, `24` refs, `0` duplicates, `PIN_VERIFIED`) | [`artifacts/constellation_core_pin.json`](artifacts/constellation_core_pin.json) |

## Verified Vulnerability & Mutant Matrix (`H01`–`H06`, `M01`–`M02`)

| ID | Advisory / Class | Target Upstream Source (`v1.86.0`) | Lean Headline Theorem | Witness Token | Parity | Reintro |
|---|---|---|---|---|---|---|
| **H01** | `CVE-2026-33186` (`GHSA-p77j-4mvh-x3m3`) | `server.go:1565-1574` (`(*Server).handleStream`) | `h01_validMethodPath_sound` | `WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS` | 14/14 | `PASS_BUG_CAUGHT` |
| **H02** | `CVE-2026-84303` (`GHSA-qc2q-p7wx-3px3`) | `internal/xds/httpfilter/rbac/rbac.go`, `internal/xds/matcher/matcher_header.go` | `h02_normalizeRbacHeader_sound` | `WITNESS_H02_XDS_RBAC_MIXED_CASE_HEADER_BYPASS` | 14/14 | `PASS_BUG_CAUGHT` |
| **H03** | `CVE-2026-84304` (`GHSA-vp52-pcj8-j9qc`) | `internal/transport/transport.go:140-199` (`recvBuffer.compactBacklogLocked`) | `h03_recvBufSys_all_reachable_bounded` | `WITNESS_H03_DATA_FRAGMENT_COMPACTION_OOM` | 14/14 | `PASS_BUG_CAUGHT` |
| **H04** | `CVE-2026-84445` (`GHSA-2v4p-qf9q-27wj`) | `internal/transport/http2_server.go:524-529`, `internal/xds/server/routing.go:65-68` | `h04_checkAuthorityHeaders_sound` | `WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED` | 14/14 | `PASS_BUG_CAUGHT` |
| **H05** | `GHSA-c8wq-grc8-qgrw` | `internal/transport/http2_server.go:541-605` (`InTapHandle` deferred `s.cancel()`) | `h05_tapSys_all_reachable_safe` | `WITNESS_H05_INTAPHANDLE_CONTEXT_TIMER_LEAK` | 14/14 | `PASS_BUG_CAUGHT` |
| **H06** | `CVE-2023-44487` (`GHSA-m425-mq94-257g`) | `server.go:1092-1111` (`streamQuota` / `atomicSemaphore`) | `h06_rapidResetSys_all_reachable_safe` | `WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS` | 14/14 | `PASS_BUG_CAUGHT` |
| **M01** | `MaxRecvMsgSize` Boundary Mutant | `rpc_util.go:795` (`(*parser).recvMsg`) | `m01_recvMsgHeaderValid_sound` | `WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS` | 14/14 | `PASS_BUG_CAUGHT` |
| **M02** | Metadata NUL/CRLF Mutant | `internal/metadata/metadata.go:93` (`hasNotPrintable` / `ValidatePair`) | `m02_validatePair_sound` | `WITNESS_M02_METADATA_NUL_CRLF_VALIDATION_BYPASS` | 14/14 | `PASS_BUG_CAUGHT` |

## Quick Verification (Run from Repository Root)

```bash
# 1. Build Pure-Init Lean 4.37.0 proof tower & replay 112 golden vectors
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Clone immutable grpc/grpc-go v1.86.0 read-only & warm GOMODCACHE once
mkdir -p third_party && git clone --depth 1 --branch v1.86.0 https://github.com/grpc/grpc-go.git third_party/grpc-go
(cd third_party/grpc-go && CGO_ENABLED=0 GOWORK=off go mod download)

# 3. Run offline Layer-1A exported Pure-Go parity & witnesses
(cd harness && CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local go test -mod=readonly -v -count=1 .)

# 4. Run Dual-Layer 112/112 parity & 8/8 isolated TempDir CVE-reintroduction
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 5. Run Dual-TCB self-test, boundary audit, verify_all, pytest, ruff, and checksums
python3 -m scripts.trust_audit self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
sha256sum -c SHA256SUMS.txt
```

## Documentation & Licensing

- **Technical Report:** [`docs/REPORT.md`](docs/REPORT.md)
- **Trusted Computing Base & Modeling Boundaries:** [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md)
- **Security Policy:** [`SECURITY.md`](SECURITY.md)
- **Licenses:** Code under MIT ([`LICENSE`](LICENSE)), data/artifacts under CC0-1.0 ([`LICENSE-DATA-CC0`](LICENSE-DATA-CC0)), documentation under CC-BY-4.0 ([`LICENSE-DOCS-CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0)).

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`ConstellationCore v1.5.0` · Palomar 5-kernel certified · Pure-Init Lean 4.37.0 real-code verification alongside `libcrux-codecert` and `wasmtime-codecert`).
<!-- fleet:constellation:end -->

## Attribution & Non-Affiliation

Independent research by **Jordan D. Endres** (ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [`https://jordanendres.com`](https://jordanendres.com)), developed with **Gemini 4 Neon xHigh**. This independent verification project is not affiliated with, endorsed by, or sponsored by Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the gRPC Authors.
