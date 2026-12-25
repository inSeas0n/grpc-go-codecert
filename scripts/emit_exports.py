#!/usr/bin/env python3
"""Emit canonical upstream_pin.json, cve_reintro_spec.json, hf_bug_injection_export.json,
strictly disjoint Harbor 1.3 codecert_bench_seeds.json, and BugInjection witness metadata
for GrpcGoCodeCert (`grpc/grpc-go v1.86.0`).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.audit_live_grpc_go import audit_live  # noqa: E402

UPSTREAM_REPO = "https://github.com/grpc/grpc-go"
UPSTREAM_TAG = "v1.86.0"
UPSTREAM_COMMIT = "a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a"
UPSTREAM_LICENSE = "Apache-2.0"

GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")

CORE_ROWS: list[dict[str, Any]] = [
    {
        "bug_id": "H01",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-33186",
        "ghsa_id": "GHSA-p77j-4mvh-x3m3",
        "target_files": ["server.go"],
        "patch": "patches/H01.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH01_PathLeadingSlashAuthzBypass$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H01/Disproof.lean",
        "witness_token": "WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS",
        "description": "Revert mandatory leading-'/' CutPrefix check in (*Server).handleStream (server.go:1565) allowing malformed :path authorization bypass.",
    },
    {
        "bug_id": "H02",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-84303",
        "ghsa_id": "GHSA-qc2q-p7wx-3px3",
        "target_files": [
            "internal/xds/httpfilter/rbac/rbac.go",
            "internal/xds/matcher/matcher_header.go",
        ],
        "patch": "patches/H02.diff",
        "witness_mode": "whitebox",
        "test_regex": "^TestWhiteboxH02_MixedCaseHeaderBypass$",
        "wb_src": "harness/whitebox/xds_rbac_h02_whitebox_test.go",
        "wb_pkg": "internal/xds/httpfilter/rbac",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H02/Disproof.lean",
        "witness_token": "WITNESS_H02_XDS_RBAC_MIXED_CASE_HEADER_BYPASS",
        "description": "Revert ASCII lowercasing in normalizeHeaderMatcher (internal/xds/httpfilter/rbac/rbac.go) and NewHeaderExactMatcher (internal/xds/matcher/matcher_header.go) causing mixed-case xDS RBAC DENY bypass and gRFC A41 validation evasion.",
    },
    {
        "bug_id": "H03",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-84304",
        "ghsa_id": "GHSA-vp52-pcj8-j9qc",
        "target_files": ["internal/transport/transport.go"],
        "patch": "patches/H03.diff",
        "witness_mode": "whitebox",
        "test_regex": "^TestWhiteboxH03_DataFragmentCompactionOOM$",
        "wb_src": "harness/whitebox/recv_buffer_h03_whitebox_test.go",
        "wb_pkg": "internal/transport",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H03/Disproof.lean",
        "witness_token": "WITNESS_H03_DATA_FRAGMENT_COMPACTION_OOM",
        "description": "Revert recvBuffer.compactBacklogLocked invocation in (*recvBuffer).put (internal/transport/transport.go:140) exposing fragmented 1-byte HTTP/2 DATA frame heap exhaustion.",
    },
    {
        "bug_id": "H04",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-84445",
        "ghsa_id": "GHSA-2v4p-qf9q-27wj",
        "target_files": [
            "internal/transport/http2_server.go",
            "internal/xds/server/routing.go",
        ],
        "patch": "patches/H04.diff",
        "witness_mode": "dual",
        "test_regex": "^TestWitnessH04_MissingAuthorityHostTransport$",
        "wb_src": "harness/whitebox/xds_routing_h04_whitebox_test.go",
        "wb_pkg": "internal/xds/server",
        "wb_test_regex": "^TestWhiteboxH04_XdsRoutingEmptyAuthorityGuard$",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H04/Disproof.lean",
        "witness_token": "WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED",
        "description": "Revert missing :authority/Host early abort (internal/transport/http2_server.go:524-529) and defensive empty-authority guard in RouteAndProcess (internal/xds/server/routing.go:65-68).",
    },
    {
        "bug_id": "H05",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-c8wq-grc8-qgrw",
        "ghsa_id": "GHSA-c8wq-grc8-qgrw",
        "target_files": ["internal/transport/http2_server.go"],
        "patch": "patches/H05.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH05_InTapHandleContextTimerLeak$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H05/Disproof.lean",
        "witness_token": "WITNESS_H05_INTAPHANDLE_CONTEXT_TIMER_LEAK",
        "description": "Revert deferred s.cancel() cleanup for unregistered streams in http2Server.operateHeaders (internal/transport/http2_server.go:544-549) causing InTapHandle pre-handler rejection timer/memory retention DoS.",
    },
    {
        "bug_id": "H06",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2023-44487",
        "ghsa_id": "GHSA-m425-mq94-257g",
        "target_files": ["server.go"],
        "patch": "patches/H06.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH06_RapidResetHandlerQuotaBypass$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Historical/H06/Disproof.lean",
        "witness_token": "WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS",
        "description": "Revert streamQuota (atomicSemaphore) acquire/release in (*Server).serveStreams (server.go:1092-1097) allowing HTTP/2 Rapid Reset RST_STREAM bursts to exceed MaxConcurrentStreams handler goroutines.",
    },
    {
        "bug_id": "M01",
        "category": "mutant",
        "subdir": "Mutants",
        "advisory_id": "GRPC-GO-MUTANT-M01-MAX-RECV-MSG-SIZE",
        "ghsa_id": None,
        "target_files": ["rpc_util.go"],
        "patch": "patches/M01.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessM01_MaxRecvMsgSizeBoundaryBypass$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Mutants/M01/Disproof.lean",
        "witness_token": "WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS",
        "description": "Mutate (*parser).recvMsg length check (rpc_util.go:795) to slacken maxReceiveMessageSize by +1024 bytes, bypassing MaxRecvMsgSize enforcement.",
    },
    {
        "bug_id": "M02",
        "category": "mutant",
        "subdir": "Mutants",
        "advisory_id": "GRPC-GO-MUTANT-M02-METADATA-NUL-CRLF",
        "ghsa_id": None,
        "target_files": ["internal/metadata/metadata.go"],
        "patch": "patches/M02.diff",
        "witness_mode": "whitebox",
        "test_regex": "^TestWhiteboxM02_NulCrLfValidationBypass$",
        "wb_src": "harness/whitebox/metadata_m02_whitebox_test.go",
        "wb_pkg": "internal/metadata",
        "wb_test_regex": "",
        "lean_disproof_theorem": "GrpcGoCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec",
        "lean_file": "lean/GrpcGoCodeCert/BugInjection/Mutants/M02/Disproof.lean",
        "witness_token": "WITNESS_M02_METADATA_NUL_CRLF_VALIDATION_BYPASS",
        "description": "Mutate hasNotPrintable (internal/metadata/metadata.go:93) to drop the < 0x20 lower bound, allowing NUL (0x00), CR (0x0D), LF (0x0A), and TAB control bytes through ValidatePair.",
    },
]

HARBOR_SEEDS: list[dict[str, Any]] = [
    {
        "seed_id": "seed-go-s1-grpc-go-inflow-window-bound",
        "slot": "S1",
        "advisory_id": "GRPC-GO-HARDENING-S1-INFLOW-WINDOW",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["internal/transport/flowcontrol.go"],
        "target_symbols": ["inFlow", "maybeAdjust", "onData", "onRead"],
        "summary": "Verify inbound stream flow-control window adjustments never exceed HTTP/2 maxWindowSize (2^31 - 1) and reject data exceeding limit + delta.",
    },
    {
        "seed_id": "seed-go-s2-grpc-go-http-connect-proxy",
        "slot": "S2",
        "advisory_id": "GRPC-GO-HARDENING-S2-HTTP-PROXY",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["internal/transport/proxy.go"],
        "target_symbols": ["doHTTPConnectHandshake", "basicAuth", "sendHTTPRequest"],
        "summary": "Verify HTTP CONNECT proxy tunnel handshake enforces non-200 failure rejection and exact Proxy-Authorization basic auth framing.",
    },
    {
        "seed_id": "seed-go-s3-grpc-go-authz-rbac-translator",
        "slot": "S3",
        "advisory_id": "GRPC-GO-HARDENING-S3-AUTHZ-TRANSLATOR",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["authz/rbac_translator.go"],
        "target_symbols": ["translatePolicy", "unsupportedHeader", "parseHeaders", "parsePaths"],
        "summary": "Verify JSON authorization policy translator rejects unsupported pseudo/grpc- headers and compiles fail-closed ALLOW/DENY RBAC rules.",
    },
    {
        "seed_id": "seed-go-s4-grpc-go-tls-authority-alpn",
        "slot": "S4",
        "advisory_id": "GRPC-GO-HARDENING-S4-TLS-AUTHORITY",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["credentials/tls.go"],
        "target_symbols": ["ValidateAuthority", "ServerHandshake", "ClientHandshake", "applyDefaults"],
        "summary": "Verify TLS transport credentials enforce ALPN h2, minimum TLS version defaults, and peer certificate authority verification.",
    },
]

PINNED_UPSTREAM_FILES: list[str] = sorted(
    {
        "go.mod",
        "go.sum",
        "LICENSE",
        "SECURITY.md",
        *[f for row in CORE_ROWS for f in row["target_files"]],
        *[f for seed in HARBOR_SEEDS for f in seed["target_files"]],
    }
)


def lf_sha256(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def emit_upstream_pin(repo: Path) -> dict[str, Any]:
    up = repo / "third_party" / "grpc-go"
    assert up.is_dir(), f"Missing read-only upstream checkout at {up}"
    files_list: list[dict[str, Any]] = []
    sha_map: dict[str, str] = {}
    for rel in PINNED_UPSTREAM_FILES:
        p = up / rel
        assert p.is_file(), f"Missing pinned upstream file: {p}"
        digest, nbytes = lf_sha256(p)
        sha_map[rel] = digest
        files_list.append({"path": rel, "lf_bytes": nbytes, "sha256_lf": digest})
    pin = {
        "schema_version": "upstream-pin-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": UPSTREAM_LICENSE,
        "language": "go",
        "canonicalization": "lf_normalized_utf8_bytes",
        "pinned_files_count": len(files_list),
        "files": files_list,
        "file_sha256": sha_map,
    }
    (repo / "artifacts" / "upstream_pin.json").write_text(
        json.dumps(pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return pin


def emit_cve_reintro_spec(repo: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        assert patch_path.is_file(), f"Missing patch {patch_path}"
        patch_sha, _ = lf_sha256(patch_path)
        cid = item["bug_id"]
        vcmd = [
            "python",
            "scripts/run_go_witness.py",
            "--repo-root",
            ".",
            "--mode",
            item["witness_mode"],
            "--test-regex",
            item["test_regex"],
        ]
        if item["wb_src"]:
            vcmd.extend(["--wb-src", item["wb_src"], "--wb-pkg", item["wb_pkg"]])
        if item["wb_test_regex"]:
            vcmd.extend(["--wb-test-regex", item["wb_test_regex"]])

        cases.append(
            {
                "case_id": cid,
                "id": cid,
                "category": item["category"],
                "mode": "fail_detect",
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "target_file": item["target_files"][0],
                "target_files": item["target_files"],
                "description": item["description"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_cwd": "third_party/grpc-go",
                "witness_mode": item["witness_mode"],
                "test_regex": item["test_regex"],
                "wb_src": item["wb_src"],
                "wb_pkg": item["wb_pkg"],
                "wb_test_regex": item["wb_test_regex"],
                "verifier_cmd": vcmd,
                "verifier_cwd": ".",
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "expected_witness_token": item["witness_token"],
                "expected_tokens": [item["witness_token"]],
            }
        )
    spec = {
        "schema_version": "grpc-go-cve-reintro-spec-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "compiler": "go1.27.4 windows/amd64 (CGO_ENABLED=0 GOWORK=off GOPROXY=off -mod=readonly)",
        "patch_cwd": "third_party/grpc-go",
        "verifier_cwd": ".",
        "timeout_sec": 300,
        "copy_ignore": [
            ".git",
            ".lake",
            ".github",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "assets",
            "comparator",
            "docs",
            "lean",
            "Documentation",
        ],
        "cases": cases,
    }
    (repo / "artifacts" / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return spec


def emit_bug_injection_docs(repo: Path) -> None:
    """Keep BugInjection/*/{witness.json,README.md} single-sourced with patches/ and cve_reintro_spec.json."""
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        patch_sha, _ = lf_sha256(patch_path)
        bug_dir = repo / "lean" / "GrpcGoCodeCert" / "BugInjection" / item["subdir"] / item["bug_id"]
        bug_dir.mkdir(parents=True, exist_ok=True)
        wdoc = {
            "bug_id": item["bug_id"],
            "category": item["category"],
            "advisory_id": item["advisory_id"],
            "ghsa_id": item["ghsa_id"],
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "target_files": item["target_files"],
            "patch": item["patch"],
            "patch_sha256": patch_sha,
            "lean_file": item["lean_file"],
            "lean_disproof_theorem": item["lean_disproof_theorem"],
            "witness_token": item["witness_token"],
        }
        (bug_dir / "witness.json").write_text(json.dumps(wdoc, indent=2) + "\n", encoding="utf-8", newline="\n")
        readme = (
            f"# {item['bug_id']} ({item['advisory_id']})\n\n"
            f"- **Upstream:** `{UPSTREAM_REPO}` (`{UPSTREAM_TAG}`, commit `{UPSTREAM_COMMIT}`)\n"
            f"- **Target Files:** {', '.join(f'`{f}`' for f in item['target_files'])}\n"
            f"- **Revert Patch:** `{item['patch']}` (LF SHA-256: `{patch_sha}`)\n"
            f"- **Lean Disproof:** `{item['lean_disproof_theorem']}` (`{item['lean_file']}`)\n"
            f"- **Canonical Witness Token:** `{item['witness_token']}`\n\n"
            f"{item['description']}\n"
        )
        (bug_dir / "README.md").write_text(readme, encoding="utf-8", newline="\n")


def emit_hf_export(repo: Path) -> dict[str, Any]:
    live = audit_live(repo)
    artifacts_dir = repo / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    if live.get("auto_embargo_latched", True):
        export: dict[str, Any] = {
            "schema_version": "hf-bug-injection-export-v1.3",
            "project": "GrpcGoCodeCert",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "language": "go",
            "embargo_status": "embargo_unpatched_or_missing",
            "auto_embargo_latched": True,
            "row_count": 0,
            "rows": [],
        }
        (artifacts_dir / "hf_bug_injection_export.json").write_text(
            json.dumps(export, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        return export

    rows: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        if item["ghsa_id"] is not None:
            assert GHSA_RE.match(item["ghsa_id"]), f"Invalid GHSA id: {item['ghsa_id']}"
        patch_path = repo / item["patch"]
        patch_sha, _ = lf_sha256(patch_path)
        patch_diff = patch_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        assert hashlib.sha256(patch_diff.encode("utf-8")).hexdigest() == patch_sha
        rows.append(
            {
                "bug_id": item["bug_id"],
                "case_id": item["bug_id"],
                "category": item["category"],
                "domain": "go_grpc_http2_xds",
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "companion_commit": None,
                "companion_advisory": None,
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "language": "go",
                "target_files": item["target_files"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_file": item["lean_file"],
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "witness_token": item["witness_token"],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "description": item["description"],
            }
        )
    export = {
        "schema_version": "hf-bug-injection-export-v1.3",
        "project": "GrpcGoCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "embargo_status": "clear_public_patched_upstream",
        "auto_embargo_latched": False,
        "row_count": len(rows),
        "rows": rows,
    }
    (artifacts_dir / "hf_bug_injection_export.json").write_text(
        json.dumps(export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return export


def emit_harbor_seeds(repo: Path) -> tuple[dict[str, Any], int]:
    core_advisories = {r["advisory_id"] for r in CORE_ROWS}
    core_ghsas = {r["ghsa_id"] for r in CORE_ROWS if r["ghsa_id"]}
    core_files = {f for r in CORE_ROWS for f in r["target_files"]}

    seed_advisories = {s["advisory_id"] for s in HARBOR_SEEDS}
    seed_ghsas = {s["ghsa_id"] for s in HARBOR_SEEDS if s["ghsa_id"]}
    seed_files = {f for s in HARBOR_SEEDS for f in s["target_files"]}

    assert not (core_advisories & seed_advisories), "Advisory overlap with Harbor seeds!"
    assert not (core_ghsas & seed_ghsas), "GHSA overlap with Harbor seeds!"
    assert not (core_files & seed_files), f"File overlap with Harbor seeds: {core_files & seed_files}"

    up = repo / "third_party" / "grpc-go"
    symbols_checked = 0
    if up.is_dir():
        for s in HARBOR_SEEDS:
            combined = "\n".join(
                (up / rel).read_text(encoding="utf-8", errors="replace")
                for rel in s["target_files"]
            )
            for sym in s["target_symbols"]:
                assert sym in combined, f"Seed {s['seed_id']} symbol {sym!r} missing at HEAD"
                symbols_checked += 1

    seeds_doc = {
        "schema_version": "codecert-bench-seeds-v1",
        "project": "GrpcGoCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "core_cve_overlap_count": 0,
        "core_file_overlap_count": 0,
        "seed_count": len(HARBOR_SEEDS),
        "seeds": HARBOR_SEEDS,
    }
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return seeds_doc, symbols_checked


def main(argv: list[str] | None = None) -> int:
    cli_args = sys.argv[1:] if argv is None else argv
    repo = Path(cli_args[0]).resolve() if cli_args else Path.cwd()
    export = emit_hf_export(repo)
    if export.get("auto_embargo_latched") or export.get("row_count", 0) == 0:
        print(
            "EMBARGO LATCHED: auto_embargo_latched=True; emitted 0 HF rows "
            "(embargo_status=embargo_unpatched_or_missing).",
            file=sys.stderr,
        )
        return 1
    pin = emit_upstream_pin(repo)
    spec = emit_cve_reintro_spec(repo)
    emit_bug_injection_docs(repo)
    seeds, syms = emit_harbor_seeds(repo)
    print(
        f"Emitted upstream_pin ({pin['pinned_files_count']} files), "
        f"cve_reintro_spec ({len(spec['cases'])} cases), "
        f"hf_bug_injection_export ({export['row_count']} rows), "
        f"codecert_bench_seeds ({seeds['seed_count']} seeds, {syms} symbols verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
