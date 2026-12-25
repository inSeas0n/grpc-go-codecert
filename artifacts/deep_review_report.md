# Independent Blind Deep Review — `GrpcGoCodeCert` (`v1.0.1`)

- **Target Repository:** `grpc-go-codecert` (candidate release `v1.0.1`, upstream pin `grpc/grpc-go v1.86.0`, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, `Apache-2.0`)
- **Review Methodology:** Read-only, strictly blind verification directly against current on-disk Lean, Go, Python, patch, artifact, receipt, and metadata files, supplemented by live read-only Lean `4.37.0` kernel/negative-control/golden-vector replay, adversarial scanner probing, patch applicability checks, checksum recomputation, and independent citation verification.
- **Release-Policy Constraints Verified:**
  - `lean/GrpcGoCodeCert/Spec/SecuritySpec.lean` and `lean/lakefile.toml` (`version = "1.0.0"`) are byte-identical to `v1.0.0` (`git diff HEAD` = 0 bytes), preserving the Palomar `comparator_hash` (`525ab3183b6de1d2b74b327327557a468f9fd87072c8722e457821c17c40681e`) bit-exact across `v1.0.1`, and this policy is explicitly documented in `docs/TRUSTED_BASE.md:28`.
  - `artifacts/paranoid_audit_receipt.json` reports `0` in-repo violations and only the 3 expected external `registry.ts` version/DOI lines pending human Zenodo `v1.0.1` minting.

---

## Summary of Audited Layers

| Layer | Scope | Status | High | Medium | Low |
|---|---|---|---:|---:|---:|
| **1. Lean 4.37.0 Proof Tower & Palomar Contract** | `lean/`, `comparator.json`, `comparator/grpc-go-codecert.json` | **PASS** | 0 | 0 | 1 |
| **2. Python Verification, Audit, Export & Witness Tooling** | `scripts/*.py`, `tests/test_grpc_go_codecert.py` | **PASS** | 0 | 0 | 4 |
| **3. Pure-Go Harness & Surgical Patches** | `harness/`, `patches/` | **PASS** | 0 | 0 | 0 |
| **4. Metadata, Numeric Consistency, Receipts, Checksums & Hygiene** | `artifacts/*.json`, `SHA256SUMS.txt`, docs, metadata, SVGs | **PASS** | 0 | 0 | 0 |
| **5. References & Citation Integrity** | `docs/REPORT.md` §5, `formalization.yaml`, `artifacts/citation_audit_summary.json` | **PASS** | 0 | 0 | 0 |
| **Total** | **All 5 Layers** | **PASS** | **0** | **0** | **5** |

---

## Findings by Severity

### High

*None.*

### Medium

*None.*

### Low

1. **Lean interpolated-string whitespace/comment lookbehind in lexical scanner (`scripts/trust_audit.py:247-251`)**
   - `_strip_lean_range` detects interpolated strings (`s!"..."`, `s! "..."`, `m!"..."`) by scanning backward from `"` across `(" ", "\t")` only (`scripts/trust_audit.py:249`).
   - Verified directly against Lean `4.37.0` (`lake env lean -D warn.sorry=true --stdin`): both `def x : String := s!\n"a {(sorry : Nat)}"` and `def x : String := s! /- hi -/ "a {(sorry : Nat)}"` are valid Lean `4.37.0` syntax (`rc=0`, emitting `warning: declaration uses 'sorry'`), yet `scan_lean_forbidden` returns `[]` because `\n` or an inline comment breaks the lookbehind and causes the `{...}` block to be stripped as a plain string.
   - **Impact:** Defense-in-depth hardening only; the repository contains zero `sorry`/holes, and the Lean `4.37.0` kernel (`-DwarningAsError=true -Dwarn.sorry=true`, `VerifyAxioms.lean`, `Challenge.lean`, and all 5 Palomar kernels) independently rejects any `sorryAx`.
   - **Recommendation:** Allow `src[k].isspace()` (or skip preceding comments on the stripped buffer) in `scripts/trust_audit.py:249`.

2. **Residual Python AST aliasing forms & unused helper in `scripts/trust_audit.py` (`scripts/trust_audit.py:345-353`, `433-499`)**
   - While `scan_python_forbidden` catches all targeted `v1.0.1` patterns (multi-import `ctypes`, `builtins.{eval,exec,__import__}`, inline `builtins.__dict__["eval"]`, `from importlib import import_module`, `name="ctypes"` kwargs, `AnnAssign`, tuple/list unpacking, multi-hop aliases, and direct `getattr(builtins, "eval")`), adversarial AST probing identified four residual indirections that return `[]`:
     - Variable-aliased `__dict__`: `import builtins; d = builtins.__dict__; d["eval"]("1")` (lines `441-443` only propagate `ast.Name` into `builtins_aliases`).
     - Dict `.get()` lookup: `builtins.__dict__.get("eval")("1")` and `__builtins__.get("eval")("1")`.
     - Aliased `getattr`: `g = getattr; g(builtins, "eval")("1")` (line `485` checks literal `func.id == "getattr"`).
     - Walrus expressions (`ast.NamedExpr`): `(e := eval)("1")` (lines `433-437` collect only `ast.Assign` and `ast.AnnAssign`).
   - Additionally, `_extract_target_names` (`scripts/trust_audit.py:345-353`) is unused dead code (0 callers outside its own recursion), and `LEAN_THEOREM_DECL_RE` (`scripts/trust_audit.py:33`) matches `[A-Za-z0-9_'.]+` and would omit guillemet-escaped theorem identifiers (`theorem «name»`) if introduced later (none exist in the repository).
   - **Impact:** Zero impact on current code (all 9 Python files under `scripts/` and `tests/` are clean and pass `ruff check --no-cache`).

3. **Dual-mode witness runner checks combined rather than per-sub-witness tokens when both sub-witnesses fail (`scripts/run_go_witness.py:167-180`)**
   - In `mode == "dual"` (`H04`), `run_witness` properly scrubs `WITNESS_*` tokens on `bf1 or bf2` (`COMPILE_ERROR_NOT_WITNESS`, lines `171-175`) and on partial pass `(rc1 == 0) != (rc2 == 0)` (`PARTIAL_DUAL_WITNESS_PASS`, lines `178-180`).
   - However, if both sub-witnesses exit non-zero without a build failure (`rc1 != 0 and rc2 != 0`), line `181` returns `rc1, out1 + "\n" + out2, False` without checking that *both* `out1` and `out2` emitted a `WITNESS_*` token. Hypothetically, if `out1` failed with `SETUP_ERROR` while `out2` emitted `WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED`, a caller testing `token in log_mut` would still observe the token from `out2`.
   - **Impact:** Low defense-in-depth note; on current `patches/H04.diff`, both sub-witnesses deterministically fail with `WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED` while clean baseline passes `rc=0`.

4. **Doc-comment string literal mismatch in `H02/Witness.lean` (`lean/GrpcGoCodeCert/BugInjection/Historical/H02/Witness.lean:15-16`)**
   - Line `15` comments `/-- Mixed-case forbidden header key "GRPC-Secret" (A41 prohibits grpc-*). -/`, whereas line `16` defines `def h02MixedGrpcKey : List Nat := [71, 82, 80, 67, 45, 115]`, which decodes to ASCII `"GRPC-s"` (as accurately described in `lean/GrpcGoCodeCert/BugInjection/Historical/H02/Disproof.lean:42` and `lean/neg/neg_03_h02_mixed_grpc_prefix.lean:1`).
   - **Impact:** Purely cosmetic comment discrepancy; zero effect on formal proofs, axioms, or hashes.

5. **Optional receipt coverage in `scripts/verify_all.py` (`scripts/verify_all.py:293-402`)**
   - `verify_all.py` validates 10 core receipts plus `SHA256SUMS.txt` (`128` files), which cryptographically pins `artifacts/cve_reintro_report.json` and `artifacts/citation_audit_summary.json`, but `check_pins_and_exports` does not semantically parse those two JSON files (it validates `artifacts/rc_cve_reintro_receipt.json` directly).
   - **Impact:** Minor completeness suggestion; both files were independently verified accurate on disk.

---

## Observations / Verified Clean Items

### Layer 1 — Lean `4.37.0` Proof Tower & Palomar Contract
- **Zero Forbidden Constructs / Zero Choice:** Verified `0` `sorry`, `0` `sorryAx`, `0` `admit`, `0` `axiom`, `0` `native_decide`, `0` `grind`, `0` `Classical.choice`, `0` `Quot.sound`, `0` Mathlib (`lean/lake-manifest.json:3` `"packages": []`), and `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]` (`lean/lakefile.toml:5`).
- **Live Kernel Replay:** Executed read-only `lake env lean -D warningAsError=true -D warn.sorry=true` on `lean/VerifyAxioms.lean` (`rc=0`) and `lean/Challenge.lean` (`rc=0`).
- **Exact Theorem Counts & Axiom Splits:**
  - `lean/VerifyAxioms.lean` pins all `74/74` public project-owned theorems (`0` missing, `0` extra): `71 []` + `3 [propext]` (`m01_buildFrameHeader_admits_within_limit`, `m01_buildFrameHeader_rejects_over_limit`, `h01_reverted_violates_spec`), matching exact per-module counts in `docs/REPORT.md:27-36` (`AuthzRoutingProofs`: 12/0, `TransportFlowProofs`: 10/0, `WireMetadataProofs`: 5/2, `CompositionProofs`: 1/0, `Historical`: 30/1, `Mutants`: 13/0).
  - Full repository counts verified exact: `74` public + `14` private = `88` project-owned theorems; `254` public + `51` private = `305` vendored `ConstellationCore v1.5.0` theorems; `393` repo-wide positive theorems across `38` positive `.lean` files.
  - `lean/Challenge.lean` pins `43/43` theorems (`40 []` + `3 [propext]`) plus `8` headline `example` blocks (`lean/Challenge.lean:13-48`), matching `comparator.json["theorem_names"]` 1:1 in exact order.
- **Header Comment Accuracy Verified:**
  - `lean/Challenge.lean:3`: accurately states `43` headline soundness, boundary, operational reachability, and BugInjection disproof theorems.
  - `lean/VerifyAxioms.lean:6, 55, 96, 125`: accurately states `(12 public theorems)`, `(10 public theorems)`, `(7 public theorems)`, `(1 public theorem)`.
  - `lean/GrpcGoCodeCert/Proofs/WireMetadataProofs.lean:3`: accurately states `ConstellationCore.WireJson`, `ConstellationCore.ByteSec`, `ConstellationCore.CertComb`, and `ConstellationCore.CryptoPrim` — line `14` opens `ConstellationCore.CryptoPrim`, and lines `42` & `64` directly consume `POW32` (`lean/Vendor/ConstellationCoreSingle.lean:1151-1155`).
- **Palomar Manifest & Hashes:** `comparator.json == comparator/grpc-go-codecert.json` (117 lines identical); recomputed `comparator_hash` matches `525ab3183b6de1d2b74b327327557a468f9fd87072c8722e457821c17c40681e`; all `41/41` `file_sha256` entries match on-disk LF-normalized SHA-256 digests.
- **Non-Vacuity & Disproofs:** Every case (`H01`–`H06`, `M01`–`M02`) includes constructive `Witness.lean`, `NonVacuity.lean` (proving clean model accepts valid inputs, rejects attack inputs, and satisfies Tier-1 `SecuritySpec.lean`), and `Disproof.lean` (proving `¬ Spec(...)` on explicit reverted/mutated models, with symmetric violation observers for operational `TransSys` models `H03`, `H05`, `H06`).
- **Negative Controls & Golden Vectors:** All `10/10` lowercase negative controls (`lean/neg/neg_01..10.lean`, zero uppercase `Neg*.lean`) fail closed with `rc=1` specifically on `Tactic 'decide' proved that the proposition ... is false`. `EmitGoldenVectors.lean --stdout` reproduces `artifacts/golden_vectors.json` byte-for-byte (`sha256 = 6e9e93337f4e41ddd1259c56ef786a5fda72792a9b63b4bbe6139eaf9e58779d`, `112` vectors = `56` accept + `56` reject, `70` exported + `42` white-box, `14` per suite).

### Layer 2 — Python Tooling & Tests
- **Scanner Self-Tests:** `scripts/trust_audit.py` passes `20/20` hard-negative self-tests covering Lean `«...»`, same-line/modifier/attribute `axiom`, `s!"{sorry}"`, `s! "{(sorry : Nat)}"`, multiline `private`, raw strings `r#"..."#`; Go `\xHH`/`\uHHHH`/`\UHHHHHHHH`/octal escapes, backticks, `//go:linkname`; Python multi-import `ctypes`, `builtins.{eval,exec,__import__}`, `builtins.__dict__["eval"]`, `from importlib import import_module`, `name="ctypes"` kwargs, `AnnAssign`, unpacking, multi-hop aliases; compile-error/silent-pass mirages; and `anti_goodhart_vendor_excluded`.
- **Fail-Closed Embargo (`scripts/emit_exports.py:421-443, 518-525`):** Always runs `audit_live(repo)` first; latches `auto_embargo_latched: true`, emits `0` rows (`rows: []`), and exits `rc=1` whenever `third_party/grpc-go` is absent or any of the 10 live patch checks fails (covered by synthetic negative tests in `tests/test_grpc_go_codecert.py:293-331`).
- **Live Upstream Audit (`scripts/audit_live_grpc_go.py:17-38`):** Applies `strip_go_comments` before substring matching, pins exact `&HeaderExactMatcher{key: strings.ToLower(key),` at line `20` (avoiding false pass from sibling matchers in `internal/xds/matcher/matcher_header.go`), passes `10/10` against pinned `third_party/grpc-go`, and matches `artifacts/live_audit_report.json` identically.
- **Verifier, Tests & Linting:** `scripts/verify_all.py:92-97` and `tests/test_grpc_go_codecert.py:42-47, 386-392` enforce JSON-escaped `\\` host-path detection; `ruff check --no-cache scripts/ tests/` passes with `0` diagnostics.

### Layer 3 — Pure-Go Harness & Surgical Patches
- **Safe Pure-Go Host:** All `6` Go files under `harness/` (`1,480` stripped LOC) contain `0` `"unsafe"` imports, `0` `"C"` imports, `0` `//go:linkname` directives, and `0` inline `grpc-go` reimplementations (`harness/go.mod:17` points directly to `../third_party/grpc-go`).
- **No False Witness Tokens on Setup/Positive-Control Branches:** Every setup failure (`SETUP_ERROR:`) and positive-control failure (`POSITIVE_CONTROL_FAILED:`) across `harness/witness_exported_test.go:29, 68, 72, 86, 116, 120, 158, 170, 189, 219, 278, 288, 308, 319`, `harness/whitebox/metadata_m02_whitebox_test.go:113`, `harness/whitebox/recv_buffer_h03_whitebox_test.go:131`, and `harness/whitebox/xds_rbac_h02_whitebox_test.go:174, 181` is cleanly separated from canonical `WITNESS_*` fatal branches.
- **Witness Line Numbers & Patches:** Every witness line number recorded in `artifacts/cve_reintro_report.json` and `artifacts/rc_cve_reintro_receipt.json` matches the exact `t.Fatalf("WITNESS_...")` line on disk (`witness_exported_test.go:75, 204, 275, 326`; `xds_rbac_h02_whitebox_test.go:197`; `recv_buffer_h03_whitebox_test.go:134`; `xds_routing_h04_whitebox_test.go:63`; `metadata_m02_whitebox_test.go:117`). All `8/8` patches (`patches/{H01..H06,M01,M02}.diff`) pass `git apply --check` (`rc=0`) against `third_party/grpc-go`, match exact 4-way LF SHA-256 across patches, `cve_reintro_spec.json`, `hf_bug_injection_export.json` (plus embedded `patch_diff`), and `BugInjection/*/witness.json`, and align with exact line ranges in `grpc/grpc-go v1.86.0`.

### Layer 4 — Metadata, Numeric Consistency, Receipts, Checksums & Hygiene
- **Dual-TCB & `rc` Zero-Residual Bridge:** Live `audit_boundary` matches `artifacts/trust_boundary_report.json` identically:
  - 4-Strata Project-Owned (`Vendor/` excluded): `32` (Tier-1) + `276` (Tier-2: `89 + 140 + 47`) + `1,545` (Disjoint Proofs) + `4,513` (Safe Host: `1,480` Go + `3,033` Python) = **`6,366` LOC** -> `32 / 6,366 = 0.5027%` (`<= 5.0%` PASS).
  - 5-Strata Full Repo: `6,366 + 4,109` (`5,019` raw canon lines) = **`10,475` LOC** -> `32 / 10,475 = 0.3055%`.
  - `rc` Zero-Residual Bridge (`artifacts/rc_trust_boundary_receipt.json`): `repo_root == "."`, `8,960 (rc total_loc) + 35 (non-blank Python docstrings) + 1,480 (Go safe-host LOC) = 10,475` (`0` residual).
- **Vendored Canon Pin (`artifacts/constellation_core_pin.json`):** `ConstellationCore v1.5.0` (`a48bb7a7f45f06b4008528ef8910ff870c16e7d2`, `225,993` bytes, `5,019` raw lines, LF SHA-256 `81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc`), `excluded_from_tier1_tcb == true`, all `6/6` pillars genuinely consumed in project Lean modules.
- **Paranoid Audit Receipt (`artifacts/paranoid_audit_receipt.json`):** `5/5` kernels passed (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), `version == "1.0.1"`, `sha256_count == 128`, `readme_bytes == 7520` (exact disk match), `llms_txt_bytes == 2520` (exact disk match), `0` in-repo violations (only the 3 expected external `registry.ts` lines).
- **Checksums, Budgets & Hygiene:** `SHA256SUMS.txt` lists `128/128` tracked files with `0` mismatches, `0` missing tracked files, and `0` extra untracked files. `llms.txt` = `2,520 B` (`<= 2,560 B`), `AGENTS.md` = `2,014 B` (`<= 2,048 B`), `100%` LF (`0` CRLF files), `0` host paths (including JSON-escaped `\\`), `0` workstation usernames, `0` forbidden brand labels, `0` unallowlisted sibling `*-codecert` slugs. Version `1.0.1` is consistently propagated across `README.md`, `AGENTS.md`, `llms.txt`, `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `pyproject.toml`, `formalization.yaml`, `docs/REPORT.md`, `docs/TRUSTED_BASE.md`, and `assets/hero-{light,dark}.svg`.

### Layer 5 — References & Citation Integrity
- Independently verified all `5/5` references in `docs/REPORT.md:45-49` as genuine with accurate authors, titles, identifiers, and URLs/DOIs:
  1. `grpc/grpc-go v1.86.0` (Apache-2.0, commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`)
  2. Leonardo de Moura & Sebastian Ullrich, *The Lean 4 Theorem Prover and Programming Language*, CADE 28, LNCS 12699, pp. 625–635, 2021 (`10.1007/978-3-030-79876-5_37`)
  3. M. Thomson & C. Benfield, *HTTP/2*, IETF RFC 9113, June 2022 (`10.17487/rfc9113`)
  4. Eric Anderson & Ashitha Santhosh, *gRPC Proposal A41: xDS RBAC Support* (`A41-xds-rbac.md`)
  5. Patrick Hayden, *Robust Passive Quantum Memory in Three Dimensions, Part I: Thermal and Zero-Temperature Perturbative Stability*, arXiv:2611.21749, November 2026 (`https://github.com/pmhayden/passive-quantum-memory`), properly placed in `related_formalizations` (separate from `sources`) in `formalization.yaml:39-45`.
- `artifacts/citation_audit_summary.json` is internally consistent (`total_references: 5`, `verified_references: 5`, `correct_count: 5`, `fabricated_references: 0`, `matched_sources: {openalex_crossref: 3, web_search: 2}`, full-text claim sum `7 + 1 + 0 + 44 = 52`).

---

Verdict: PASS
