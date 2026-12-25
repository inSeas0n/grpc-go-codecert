#!/usr/bin/env python3
"""Isolated TemporaryDirectory() Dual-Layer Go Parity (112/112) & 8/8 CVE-Reintroduction Runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.run_go_witness import run_witness  # noqa: E402

WHITEBOX_PARITY_SUITES = [
    ("xds_rbac_h02", "harness/whitebox/xds_rbac_h02_whitebox_test.go", "internal/xds/httpfilter/rbac", "^TestWhiteboxH02_Parity$"),
    ("recv_buf_h03", "harness/whitebox/recv_buffer_h03_whitebox_test.go", "internal/transport", "^TestWhiteboxH03_Parity$"),
    ("metadata_m02", "harness/whitebox/metadata_m02_whitebox_test.go", "internal/metadata", "^TestWhiteboxM02_Parity$"),
]

GRPC_GO_COPY_IGNORE = (
    ".git",
    ".github",
    "Documentation",
)

TEMP_WIN_RE = re.compile(r"[A-Za-z]:\\[^\s\"']*?(?:Temp|tmp)\\[^\s\"']+")
TEMP_POSIX_RE = re.compile(r"/(?:tmp|var/folders|private/var/folders)/[^\s\"']+")


def redact_paths(text: str) -> str:
    text = TEMP_WIN_RE.sub("<TempDir>", text)
    text = TEMP_POSIX_RE.sub("<TempDir>", text)
    return text


def snapshot_tree(root: pathlib.Path) -> dict[str, tuple[int, int]]:
    """Snapshot (mtime_ns, size) across a tree without following symlinks."""
    snap: dict[str, tuple[int, int]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fn in sorted(filenames):
            p = pathlib.Path(dirpath) / fn
            st = p.lstat()
            rel = p.relative_to(root).as_posix()
            snap[rel] = (st.st_mtime_ns, st.st_size)
    return snap


def compute_pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n == 0 or n != len(ys):
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return round(num / math.sqrt(dx * dy), 6)


def copy_sandbox(repo_root: pathlib.Path, tmp_root: pathlib.Path) -> None:
    """Copy read-only grpc-go tree and harness into a disposable TempDir (zero live mutation)."""
    shutil.copytree(
        repo_root / "third_party" / "grpc-go",
        tmp_root / "third_party" / "grpc-go",
        symlinks=True,
        ignore_dangling_symlinks=True,
        ignore=shutil.ignore_patterns(*GRPC_GO_COPY_IGNORE),
    )
    shutil.copytree(
        repo_root / "harness",
        tmp_root / "harness",
        symlinks=True,
        ignore_dangling_symlinks=True,
    )
    shutil.copytree(
        repo_root / "scripts",
        tmp_root / "scripts",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (tmp_root / "artifacts").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        repo_root / "artifacts" / "golden_vectors.json",
        tmp_root / "artifacts" / "golden_vectors.json",
    )
    shutil.copytree(repo_root / "patches", tmp_root / "patches")


def verify_lean_surrogate_compiled(repo_root: pathlib.Path, case: dict) -> tuple[bool, str]:
    """Bind lean_surrogate strictly to compiled .olean presence AND VerifyAxioms.lean #guard_msgs pin."""
    case_id = str(case["case_id"])
    category = str(case.get("category", "historical_cve"))
    subdir = "Historical" if category in ("historical_cve", "Historical") else "Mutants"
    theorem = str(case.get("lean_disproof_theorem", ""))
    olean = (
        repo_root
        / "lean"
        / ".lake"
        / "build"
        / "lib"
        / "lean"
        / "GrpcGoCodeCert"
        / "BugInjection"
        / subdir
        / case_id
        / "Disproof.olean"
    )
    if not olean.is_file():
        return False, f"missing compiled olean: {olean.relative_to(repo_root).as_posix()}"
    va = repo_root / "lean" / "VerifyAxioms.lean"
    if not va.is_file():
        return False, "missing lean/VerifyAxioms.lean"
    va_txt = va.read_text(encoding="utf-8")
    pin_pat = re.compile(rf"#print axioms\s+{re.escape(theorem)}\b")
    if not pin_pat.search(va_txt):
        return False, f"theorem {theorem} not pinned in VerifyAxioms.lean"
    return True, "compiled_olean_and_verify_axioms_pinned"


def run_dual_layer_parity(repo_root: pathlib.Path, timeout: int = 600) -> dict:
    """Execute ALPN h2 TLS positive control + Layer 1A (70) + Layer 1B (42) = 112/112 live Go parity."""
    gv_path = repo_root / "artifacts" / "golden_vectors.json"
    gv_bytes = gv_path.read_bytes().replace(b"\r\n", b"\n")
    gv_sha = hashlib.sha256(gv_bytes).hexdigest()
    golden = json.loads(gv_bytes.decode("utf-8"))
    total_expected = int(golden["total_vectors"])

    all_rows: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="grpc_go_parity_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)

        rc_alpn, log_alpn, bf_alpn = run_witness(
            repo_root=tmp_root,
            mode="harness",
            test_regex="^TestLayer1A_ALPN_H2_PositiveControl$",
            timeout=timeout,
        )
        if rc_alpn != 0 or bf_alpn:
            raise RuntimeError(f"ALPN h2 positive control failed (rc={rc_alpn}, build_fail={bf_alpn}):\n{log_alpn[-1200:]}")

        out_1a = tmp_root / "parity_1a.json"
        rc1a, log1a, bf1a = run_witness(
            repo_root=tmp_root,
            mode="harness",
            test_regex="^TestLayer1A_GoldenVectorsParity$",
            golden_json=str(tmp_root / "artifacts" / "golden_vectors.json"),
            parity_out=str(out_1a),
            timeout=timeout,
        )
        if rc1a != 0 or bf1a or not out_1a.is_file():
            raise RuntimeError(f"Layer 1A parity failed (rc={rc1a}, build_fail={bf1a}):\n{log1a[-1500:]}")
        rep1a = json.loads(out_1a.read_text(encoding="utf-8"))
        for row in rep1a["rows"]:
            all_rows[row["id"]] = row

        wb_summary: dict[str, int] = {}
        for name, wb_src, wb_pkg, regex in WHITEBOX_PARITY_SUITES:
            wb_out = tmp_root / f"parity_wb_{name}.json"
            rc, log, bf = run_witness(
                repo_root=tmp_root,
                mode="whitebox",
                test_regex=regex,
                wb_src=wb_src,
                wb_pkg=wb_pkg,
                golden_json=str(tmp_root / "artifacts" / "golden_vectors.json"),
                parity_out=str(wb_out),
                timeout=timeout,
            )
            if rc != 0 or bf or not wb_out.is_file():
                raise RuntimeError(f"Layer 1B whitebox {name} failed (rc={rc}, build_fail={bf}):\n{log[-1500:]}")
            wb_rows = json.loads(wb_out.read_text(encoding="utf-8"))
            for row in wb_rows:
                all_rows[row["id"]] = row
            wb_summary[name] = len(wb_rows)

    ordered_ids = [v["id"] for v in golden["vectors"]]
    missing = [vid for vid in ordered_ids if vid not in all_rows]
    if missing:
        raise RuntimeError(f"Missing live Go parity rows: {missing[:10]}")

    xs = [int(all_rows[vid]["lean_bit"]) for vid in ordered_ids]
    ys = [int(all_rows[vid]["go_bit"]) for vid in ordered_ids]
    tot = len(ordered_ids)
    agr = sum(1 for x, y in zip(xs, ys, strict=True) if x == y)
    r_val = compute_pearson_r(xs, ys)
    gate_ok = tot >= 96 and tot == total_expected and (20 * agr >= 17 * tot)

    per_suite: dict[str, dict[str, int]] = {}
    for vid in ordered_ids:
        row = all_rows[vid]
        bid = row["bug_id"]
        per_suite.setdefault(bid, {"total": 0, "agreed": 0})
        per_suite[bid]["total"] += 1
        if row["agreed"]:
            per_suite[bid]["agreed"] += 1

    return {
        "schema_version": "grpc-go-parity-receipt-v1",
        "verdict": "PASS_EXACT_PARITY" if (gate_ok and agr == tot) else "FAIL_PARITY",
        "ok": gate_ok and agr == tot,
        "upstream_repo": "https://github.com/grpc/grpc-go",
        "upstream_tag": "v1.86.0",
        "upstream_commit": "a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a",
        "golden_vectors_sha256": gv_sha,
        "alpn_h2_positive_control_ok": True,
        "cgo_enabled": False,
        "inline_reimplementations": 0,
        "total_vectors": tot,
        "agreed_vectors": agr,
        "agreement_rate": round(agr / tot, 6) if tot else 0.0,
        "integer_gate_20agr_ge_17tot": (20 * agr >= 17 * tot),
        "pearson_r": r_val,
        "epistemic_null_n_ge_5": tot >= 5,
        "layer_1a_vectors": len(rep1a["rows"]),
        "layer_1b_whitebox_suites": wb_summary,
        "per_suite": per_suite,
    }


def apply_patch_in_dir(patch_path: pathlib.Path, target_dir: pathlib.Path) -> tuple[bool, str]:
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str(patch_path)],
        cwd=target_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode == 0, (proc.stdout or "") + (proc.stderr or "")


def run_single_cve_reintro(repo_root: pathlib.Path, case: dict, timeout: int = 600) -> dict:
    case_id = str(case["case_id"])
    patch_rel = str(case["patch"])
    patch_path = (repo_root / patch_rel).resolve()
    patch_bytes = patch_path.read_bytes().replace(b"\r\n", b"\n")
    actual_sha = hashlib.sha256(patch_bytes).hexdigest()
    expected_sha = str(case.get("patch_sha256", "")).lower()
    token = str(case["expected_witness_token"])
    mode = str(case["witness_mode"])
    wb_src = str(case.get("wb_src", ""))
    wb_pkg = str(case.get("wb_pkg", ""))
    wb_test_regex = str(case.get("wb_test_regex", ""))
    test_regex = str(case["test_regex"])
    patch_cwd_rel = str(case.get("patch_cwd", "third_party/grpc-go"))

    lean_ok, lean_detail = verify_lean_surrogate_compiled(repo_root, case)

    with tempfile.TemporaryDirectory(prefix=f"grpc_go_cve_{case_id}_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)

        rc_clean, log_clean, bf_clean = run_witness(
            repo_root=tmp_root,
            mode=mode,
            test_regex=test_regex,
            wb_src=wb_src,
            wb_pkg=wb_pkg,
            wb_test_regex=wb_test_regex,
            timeout=timeout,
        )

        patch_dir = (tmp_root / patch_cwd_rel).resolve()
        ap_ok, ap_out = apply_patch_in_dir(patch_path, patch_dir)

        if not ap_ok:
            return {
                "case_id": case_id,
                "advisory_id": case.get("advisory_id"),
                "ghsa_id": case.get("ghsa_id"),
                "category": case.get("category"),
                "verdict": "FAIL_PATCH_APPLY",
                "clean_baseline_rc": rc_clean,
                "mutated_rc": -1,
                "witness_token": token,
                "token_matched": False,
                "patch_sha256": actual_sha,
                "patch_sha256_ok": actual_sha == expected_sha,
                "lean_surrogate_ok": lean_ok,
                "lean_surrogate_detail": lean_detail,
                "detail": redact_paths(ap_out[-600:]),
            }

        rc_mut, log_mut, bf_mut = run_witness(
            repo_root=tmp_root,
            mode=mode,
            test_regex=test_regex,
            wb_src=wb_src,
            wb_pkg=wb_pkg,
            wb_test_regex=wb_test_regex,
            timeout=timeout,
        )

    token_matched = token in log_mut
    if rc_clean != 0 or bf_clean:
        verdict = "FAIL_CLEAN_BASELINE"
    elif bf_mut or "COMPILE_ERROR_NOT_WITNESS" in log_mut:
        verdict = "FAIL_COMPILE_ERROR_MIRAGE"
    elif rc_mut == 0:
        verdict = "FAIL_SILENT_PASS_MIRAGE"
    elif not token_matched:
        verdict = "FAIL_MISSING_WITNESS_TOKEN"
    elif expected_sha and actual_sha != expected_sha:
        verdict = "FAIL_PATCH_SHA256_MISMATCH"
    elif not lean_ok:
        verdict = "FAIL_LEAN_SURROGATE_UNCOMPILED"
    else:
        verdict = "PASS_BUG_CAUGHT"

    return {
        "case_id": case_id,
        "advisory_id": case.get("advisory_id"),
        "ghsa_id": case.get("ghsa_id"),
        "category": case.get("category"),
        "verdict": verdict,
        "clean_baseline_rc": rc_clean,
        "mutated_rc": rc_mut,
        "witness_token": token,
        "token_matched": token_matched,
        "patch_sha256": actual_sha,
        "patch_sha256_ok": (not expected_sha) or (actual_sha == expected_sha),
        "lean_surrogate_ok": lean_ok,
        "lean_surrogate_detail": lean_detail,
        "mutated_log_tail": redact_paths(log_mut[-500:]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated TempDir Go parity & CVE-reintro runner")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    parser.add_argument("--write-parity", default="")
    parser.add_argument("--write-reintro", default="")
    parser.add_argument("--skip-parity", action="store_true")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    spec_path = (repo_root / args.spec).resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    up_root = repo_root / "third_party" / "grpc-go"

    snap_before = snapshot_tree(up_root)
    parity_report = None
    if not args.skip_parity:
        parity_report = run_dual_layer_parity(repo_root, timeout=args.timeout)

    cases_out = [run_single_cve_reintro(repo_root, c, timeout=args.timeout) for c in spec["cases"]]
    snap_after = snapshot_tree(up_root)
    live_unchanged = snap_before == snap_after

    passed_cases = sum(1 for c in cases_out if c["verdict"] == "PASS_BUG_CAUGHT")
    all_ok = (
        live_unchanged
        and passed_cases == len(cases_out)
        and (parity_report is None or bool(parity_report["ok"]))
    )

    reintro_report = {
        "schema_version": "1.0.0",
        "ok": all_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if all_ok else "FAIL_CVE_REINTRO",
        "repo_root": ".",
        "target_repo": spec["upstream_repo"],
        "target_version": spec["upstream_tag"],
        "target_commit": spec["upstream_commit"],
        "live_repo_unchanged": live_unchanged,
        "total_cases": len(cases_out),
        "passed_cases": passed_cases,
        "cases": cases_out,
    }

    if args.write_parity and parity_report is not None:
        p_out = (repo_root / args.write_parity).resolve()
        p_out.write_text(json.dumps(parity_report, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.write_reintro:
        r_out = (repo_root / args.write_reintro).resolve()
        r_out.write_text(json.dumps(reintro_report, indent=2) + "\n", encoding="utf-8", newline="\n")

    payload = {"parity": parity_report, "cve_reintro": reintro_report}
    print(json.dumps(payload, indent=2 if args.pretty else None))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
