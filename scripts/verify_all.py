#!/usr/bin/env python3
"""Deterministic single-entry verifier for GrpcGoCodeCert (`grpc/grpc-go v1.86.0`).

Emits a deterministic JSON report (`artifacts/verify_all_report.json`) with zero volatile
timestamps or `elapsed_sec` fields so repeated `--strict` runs produce zero diff.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_grpc_go import audit_live  # noqa: E402
from scripts.build_comparator import collect_file_sha256, compute_comparator_hash  # noqa: E402
from scripts.trust_audit import audit_boundary, run_self_test  # noqa: E402

EXPECTED_UPSTREAM_TAG = "v1.86.0"
EXPECTED_UPSTREAM_COMMIT = "a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a"
EXPECTED_UPSTREAM_PIN_COUNT = 16
EXPECTED_CORE_VERSION = "1.5.0"
EXPECTED_CORE_COMMIT = "a48bb7a7f45f06b4008528ef8910ff870c16e7d2"
EXPECTED_CORE_SHA256 = "81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc"
EXPECTED_CORE_BYTES = 225993
EXPECTED_TOTAL_VECTORS = 112
EXPECTED_GOLDEN_SHA256 = "6e9e93337f4e41ddd1259c56ef786a5fda72792a9b63b4bbe6139eaf9e58779d"

EXPECTED_MODULE_AXIOMS: dict[str, tuple[int, int]] = {
    "GrpcGoCodeCert.Proofs.AuthzRoutingProofs": (12, 0),
    "GrpcGoCodeCert.Proofs.TransportFlowProofs": (10, 0),
    "GrpcGoCodeCert.Proofs.WireMetadataProofs": (5, 2),
    "GrpcGoCodeCert.Proofs.CompositionProofs": (1, 0),
    "GrpcGoCodeCert.BugInjection.Historical": (30, 1),
    "GrpcGoCodeCert.BugInjection.Mutants": (13, 0),
}

FORBIDDEN_AXIOMS = (
    "Classical.choice",
    "Quot.sound",
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
)

BAD_NEG_ERROR_MARKERS = (
    "unknown module prefix",
    "object file",
    "no such file",
    "unexpected token",
    "expected command",
    "failed to synthesize",
)

SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "third_party",
    "build",
    "out",
    "tmp",
}

TEXT_EXTS = {
    ".lean",
    ".go",
    ".mod",
    ".sum",
    ".py",
    ".sh",
    ".json",
    ".sha256",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".diff",
    ".txt",
    ".svg",
    ".cff",
}

HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]+(?:Users|Anti" + r"gravity)"
    + r"|/mnt/[a-z]/+(?:Users|Anti" + r"gravity)"
    + r"|AppData[/\\]+Local[/\\]+Temp"
    + r"|\b" + "jd" + "end" + r"\b)",
    re.IGNORECASE,
)

FORBIDDEN_LABELS = (
    "Google " + "Research",
    "Anthro" + "pic",
    "NATURE " + "2-COL",
    "Nature " + "Preprint PDF",
    "analytica" + ".gg",
)

PROOF_MODULES = {
    "h01_": "GrpcGoCodeCert.Proofs.AuthzRoutingProofs",
    "h02_": "GrpcGoCodeCert.Proofs.AuthzRoutingProofs",
    "h04_": "GrpcGoCodeCert.Proofs.AuthzRoutingProofs",
    "h03_": "GrpcGoCodeCert.Proofs.TransportFlowProofs",
    "h05_": "GrpcGoCodeCert.Proofs.TransportFlowProofs",
    "h06_": "GrpcGoCodeCert.Proofs.TransportFlowProofs",
    "m01_": "GrpcGoCodeCert.Proofs.WireMetadataProofs",
    "m02_": "GrpcGoCodeCert.Proofs.WireMetadataProofs",
    "master_": "GrpcGoCodeCert.Proofs.CompositionProofs",
}


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def classify_axiom_bucket(decl_name: str) -> str:
    if decl_name.startswith("GrpcGoCodeCert.Proofs."):
        short = decl_name[len("GrpcGoCodeCert.Proofs."):]
        for pfx, mod in PROOF_MODULES.items():
            if short.startswith(pfx):
                return mod
    if decl_name.startswith("GrpcGoCodeCert.BugInjection.Historical."):
        return "GrpcGoCodeCert.BugInjection.Historical"
    if decl_name.startswith("GrpcGoCodeCert.BugInjection.Mutants."):
        return "GrpcGoCodeCert.BugInjection.Mutants"
    return "Other"


def check_lean_tower(repo: Path, skip_build: bool) -> dict[str, Any]:
    lean_dir = repo / "lean"
    env = base_env()
    if not skip_build:
        b = subprocess.run(["lake", "build"], cwd=str(lean_dir), env=env, capture_output=True, text=True)
        if b.returncode != 0:
            return {"ok": False, "error": f"lake build failed: {b.stderr or b.stdout}"}

    va_res = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(lean_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    ch_res = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "Challenge.lean"],
        cwd=str(lean_dir),
        env=env,
        capture_output=True,
        text=True,
    )

    va_txt = (lean_dir / "VerifyAxioms.lean").read_text(encoding="utf-8")
    per_mod: dict[str, list[int]] = {}
    disallowed_found: list[str] = []
    for line in va_txt.splitlines():
        m = re.match(r"^/-- info: '([^']+)'\s+(.*)\s+-/$", line.strip())
        if not m:
            continue
        fq, msg = m.group(1), m.group(2)
        if any(bad in msg for bad in FORBIDDEN_AXIOMS):
            disallowed_found.append(f"{fq}: {msg}")
        bucket = classify_axiom_bucket(fq)
        pair = per_mod.setdefault(bucket, [0, 0])
        if "does not depend on any axioms" in msg:
            pair[0] += 1
        elif msg == "depends on axioms: [propext]":
            pair[1] += 1
        else:
            disallowed_found.append(f"{fq}: {msg}")

    per_mod_tuples = {k: (v[0], v[1]) for k, v in per_mod.items()}
    va_zero = sum(v[0] for v in per_mod.values())
    va_propext = sum(v[1] for v in per_mod.values())

    ch_txt = (lean_dir / "Challenge.lean").read_text(encoding="utf-8")
    ch_pins = re.findall(r"#print axioms\s+([A-Za-z0-9_.']+)", ch_txt)
    comp = json.loads((repo / "comparator.json").read_text(encoding="utf-8"))
    comp_mirror = json.loads((repo / "comparator" / "grpc-go-codecert.json").read_text(encoding="utf-8"))
    exp_comp_hash = compute_comparator_hash(repo)
    exp_file_sha = collect_file_sha256(repo)
    comp_match = (
        comp.get("theorem_names") == ch_pins
        and comp == comp_mirror
        and comp.get("comparator_hash") == exp_comp_hash
    )
    file_sha_ok = comp.get("file_sha256") == exp_file_sha

    neg_dir = lean_dir / "neg"
    neg_files = sorted(neg_dir.glob("neg_*.lean"))
    uppercase_neg = [p.name for p in neg_dir.glob("*.lean") if p.name.startswith("Neg")]
    neg_passed = 0
    neg_bad: list[str] = []
    for nf in neg_files:
        nr = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(lean_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        out_lower = ((nr.stdout or "") + "\n" + (nr.stderr or "")).lower()
        if nr.returncode != 0 and not any(m in out_lower for m in BAD_NEG_ERROR_MARKERS):
            neg_passed += 1
        else:
            neg_bad.append(nf.name)

    gv_path = repo / "artifacts" / "golden_vectors.json"
    gv_disk = gv_path.read_bytes().replace(b"\r\n", b"\n")
    gr = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "--run", "EmitGoldenVectors.lean", "--stdout"],
        cwd=str(lean_dir),
        env=env,
        capture_output=True,
    )
    gv_replay_ok = gr.returncode == 0 and gr.stdout.replace(b"\r\n", b"\n") == gv_disk
    gv_doc = json.loads(gv_disk.decode("utf-8"))
    gv_sha = hashlib.sha256(gv_disk).hexdigest()

    ok = (
        va_res.returncode == 0
        and ch_res.returncode == 0
        and not disallowed_found
        and per_mod_tuples == EXPECTED_MODULE_AXIOMS
        and comp_match
        and file_sha_ok
        and len(neg_files) == 10
        and neg_passed == 10
        and not uppercase_neg
        and gv_replay_ok
        and gv_doc.get("total_vectors") == EXPECTED_TOTAL_VECTORS
        and gv_sha == EXPECTED_GOLDEN_SHA256
    )
    return {
        "ok": ok,
        "verify_axioms_rc": va_res.returncode,
        "challenge_rc": ch_res.returncode,
        "audited_public_theorems": va_zero + va_propext,
        "zero_axiom_theorems": va_zero,
        "propext_only_theorems": va_propext,
        "disallowed_axioms": disallowed_found,
        "per_module_axioms": {k: {"zero": v[0], "propext": v[1]} for k, v in sorted(per_mod_tuples.items())},
        "challenge_pins": len(ch_pins),
        "comparator_pins_exact_match": comp_match,
        "comparator_file_sha256_ok": file_sha_ok,
        "neg_controls_rejected": neg_passed,
        "neg_controls_total": len(neg_files),
        "neg_controls_bad": neg_bad,
        "golden_vectors_total": gv_doc.get("total_vectors"),
        "golden_vectors_sha256": gv_sha,
        "golden_vectors_replay_exact": gv_replay_ok,
    }


def check_pins_and_exports(repo: Path, live_tcb: dict[str, Any]) -> dict[str, Any]:
    core_pin = json.loads((repo / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor_path = repo / core_pin["vendored_path"]
    vendor_sha, vendor_bytes = sha256_lf(vendor_path)
    core_ok = (
        core_pin["version"] == EXPECTED_CORE_VERSION
        and core_pin["tag_commit"] == EXPECTED_CORE_COMMIT
        and core_pin["sha256"] == EXPECTED_CORE_SHA256
        and vendor_sha == EXPECTED_CORE_SHA256
        and vendor_bytes == EXPECTED_CORE_BYTES
    )

    up_pin = json.loads((repo / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    up_ok = (
        up_pin["upstream_tag"] == EXPECTED_UPSTREAM_TAG
        and up_pin["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
        and up_pin["pinned_files_count"] == EXPECTED_UPSTREAM_PIN_COUNT
    )
    up_dir = repo / "third_party" / "grpc-go"
    if up_dir.is_dir():
        for rel, exp_sha in up_pin["file_sha256"].items():
            got_sha, _ = sha256_lf(up_dir / rel)
            if got_sha != exp_sha:
                up_ok = False

    hf = json.loads((repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((repo / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    patch_parity_ok = hf.get("row_count") == 8 and hf.get("language") == "go"
    for row in hf["rows"]:
        p_sha, _ = sha256_lf(repo / row["patch"])
        d_sha = hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest()
        if not (row["patch_sha256"] == p_sha == d_sha):
            patch_parity_ok = False
    core_advs = {r["advisory_id"] for r in hf["rows"]}
    seed_advs = {s["advisory_id"] for s in seeds["seeds"]}
    core_files = {f for r in hf["rows"] for f in r["target_files"]}
    seed_files = {f for s in seeds["seeds"] for f in s["target_files"]}
    disjoint_ok = not (core_advs & seed_advs) and not (core_files & seed_files) and seeds.get("seed_count") == 4

    rc_reintro_path = repo / "artifacts" / "rc_cve_reintro_receipt.json"
    reintro_ok = False
    reintro_passed = 0
    if rc_reintro_path.is_file():
        rc_r = json.loads(rc_reintro_path.read_text(encoding="utf-8"))
        cases = rc_r.get("cases", [])
        reintro_passed = sum(1 for c in cases if c.get("verdict") == "PASS_BUG_CAUGHT")
        reintro_ok = (
            rc_r.get("live_repo_unchanged") is True
            and reintro_passed == 8
            and len(cases) == 8
        )

    live_audit_path = repo / "artifacts" / "live_audit_report.json"
    live_audit_ok = False
    if live_audit_path.is_file():
        la = json.loads(live_audit_path.read_text(encoding="utf-8"))
        live_audit_ok = (
            la.get("ok") is True
            and la.get("status") == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
            and la.get("auto_embargo_latched") is False
            and la.get("ghsa_patched_verified") is True
        )
        if up_dir.is_dir():
            live_now = audit_live(repo)
            live_audit_ok = (
                live_audit_ok
                and live_now.get("ok") is True
                and live_now.get("auto_embargo_latched") is False
                and live_now == la
            )

    parity_path = repo / "artifacts" / "go_parity_receipt.json"
    parity_ok = False
    if parity_path.is_file():
        pr = json.loads(parity_path.read_text(encoding="utf-8"))
        parity_ok = (
            pr.get("verdict") == "PASS_EXACT_PARITY"
            and pr.get("golden_vectors_sha256") == EXPECTED_GOLDEN_SHA256
            and pr.get("agreed_vectors") == EXPECTED_TOTAL_VECTORS
            and pr.get("total_vectors") == EXPECTED_TOTAL_VECTORS
            and float(pr.get("agreement_rate", 0.0)) == 1.0
            and float(pr.get("pearson_r", 0.0)) == 1.0
            and pr.get("alpn_h2_positive_control_ok") is True
            and pr.get("cgo_enabled") is False
            and pr.get("inline_reimplementations") == 0
        )

    tcb_disk_ok = False
    tcb_disk_path = repo / "artifacts" / "trust_boundary_report.json"
    if tcb_disk_path.is_file():
        td = json.loads(tcb_disk_path.read_text(encoding="utf-8"))
        s4_disk = td.get("strata_4_project_owned", {})
        s4_live = live_tcb.get("strata_4_project_owned", {})
        s5_disk = td.get("strata_5_full_repo", {})
        s5_live = live_tcb.get("strata_5_full_repo", {})
        tcb_disk_ok = (
            s4_disk == s4_live
            and s5_disk == s5_live
            and td.get("per_file") == live_tcb.get("per_file")
        )

    rc_tb_ok = False
    rc_tb_path = repo / "artifacts" / "rc_trust_boundary_receipt.json"
    if rc_tb_path.is_file():
        rc_tb = json.loads(rc_tb_path.read_text(encoding="utf-8"))
        bridge = live_tcb.get("rc_bridge_components", {})
        rc_tb_ok = (
            rc_tb.get("ok") is True
            and rc_tb.get("repo_root") == "."
            and int(rc_tb.get("total_loc", -1)) + int(bridge.get("python_docstring_lines", 0)) + int(bridge.get("go_safe_host_loc", 0))
            == int(live_tcb.get("strata_5_full_repo", {}).get("full_repo_total_loc", -2))
        )

    paranoid_ok = False
    paranoid_path = repo / "artifacts" / "paranoid_audit_receipt.json"
    if paranoid_path.is_file():
        pa = json.loads(paranoid_path.read_text(encoding="utf-8"))
        repos = pa.get("repos", [])
        repo_rec = repos[0] if len(repos) == 1 else {}
        in_repo_violations = [v for v in repo_rec.get("violations", []) if not str(v).startswith("registry.ts ")]
        paranoid_ok = (
            pa.get("lean_check_level") == "KERNEL_PARANOID"
            and len(pa.get("kernels_passed", [])) == 5
            and repo_rec.get("sha256_verified") is True
            and repo_rec.get("ux_clean") is True
            and repo_rec.get("lean_lexical_clean") is True
            and repo_rec.get("palomar_ready") is True
            and repo_rec.get("version") == "1.0.1"
            and repo_rec.get("comparator_hash") == compute_comparator_hash(repo)
            and in_repo_violations == []
        )

    return {
        "ok": core_ok and up_ok and patch_parity_ok and disjoint_ok and reintro_ok and live_audit_ok and parity_ok and tcb_disk_ok and rc_tb_ok and paranoid_ok,
        "core_pin_ok": core_ok,
        "upstream_pin_ok": up_ok,
        "hf_rows": hf["row_count"],
        "patch_3way_sha_ok": patch_parity_ok,
        "harbor_seeds_count": seeds["seed_count"],
        "harbor_disjoint_ok": disjoint_ok,
        "cve_reintro_passed": reintro_passed,
        "cve_reintro_ok": reintro_ok,
        "live_audit_ok": live_audit_ok,
        "go_parity_ok": parity_ok,
        "trust_boundary_disk_parity_ok": tcb_disk_ok,
        "rc_trust_boundary_ok": rc_tb_ok,
        "paranoid_audit_ok": paranoid_ok,
    }


def check_text_hygiene(repo: Path) -> dict[str, Any]:
    crlf_files: list[str] = []
    host_leaks: list[str] = []
    label_leaks: list[str] = []
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() not in TEXT_EXTS and p.name not in (".gitattributes", ".gitignore") and not p.name.startswith("LICENSE"):
            continue
        rel = p.relative_to(repo).as_posix()
        raw = p.read_bytes()
        if b"\r" in raw:
            crlf_files.append(rel)
        txt = raw.decode("utf-8", errors="replace")
        if HOST_LEAK_RE.search(txt):
            host_leaks.append(rel)
        for lbl in FORBIDDEN_LABELS:
            if lbl in txt:
                label_leaks.append(f"{rel}:{lbl}")
    return {
        "ok": not crlf_files and not host_leaks and not label_leaks,
        "crlf_files": crlf_files,
        "host_path_leaks": host_leaks,
        "forbidden_label_leaks": label_leaks,
    }


def check_sha256sums(repo: Path) -> dict[str, Any]:
    sums_path = repo / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return {"ok": False, "listed": 0, "mismatches": ["SHA256SUMS.txt missing"], "missing_tracked": []}
    listed: dict[str, str] = {}
    mismatches: list[str] = []
    for ln in sums_path.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s:
            continue
        parts = s.split(None, 1)
        if len(parts) != 2:
            mismatches.append(f"malformed:{s}")
            continue
        digest, rel = parts
        listed[rel] = digest
        target = repo / rel
        if not target.is_file():
            mismatches.append(f"missing:{rel}")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            mismatches.append(f"sha256:{rel}")
    missing_tracked: list[str] = []
    if (repo / ".git").exists():
        ls = subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, check=False)
        if ls.returncode == 0:
            tracked = {ln.strip() for ln in ls.stdout.splitlines() if ln.strip() and ln.strip() != "SHA256SUMS.txt"}
            missing_tracked = sorted(tracked - set(listed))
    return {
        "ok": not mismatches and not missing_tracked and len(listed) > 0,
        "listed": len(listed),
        "mismatches": mismatches,
        "missing_tracked": missing_tracked,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="GrpcGoCodeCert Deterministic Verifier")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--skip-lake-build", action="store_true")
    ap.add_argument("--skip-sha256", action="store_true")
    ap.add_argument("--write", type=str, default="")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    lean_chk = check_lean_tower(repo, skip_build=args.skip_lake_build)
    tcb = audit_boundary(repo)
    st = run_self_test()
    pins = check_pins_and_exports(repo, tcb)
    hygiene = check_text_hygiene(repo)
    sums = {"ok": True, "skipped": True} if args.skip_sha256 else check_sha256sums(repo)

    overall_ok = bool(lean_chk["ok"] and tcb["ok"] and st["ok"] and pins["ok"] and hygiene["ok"] and sums["ok"])
    report = {
        "schema_version": "grpc-go-verify-all-v1",
        "project": "GrpcGoCodeCert",
        "upstream_repo": "https://github.com/grpc/grpc-go",
        "upstream_tag": EXPECTED_UPSTREAM_TAG,
        "upstream_commit": EXPECTED_UPSTREAM_COMMIT,
        "ok": overall_ok,
        "lean_tower": lean_chk,
        "dual_tcb": {
            "ok": tcb["ok"],
            "strata_4_project_owned": tcb["strata_4_project_owned"],
            "strata_5_full_repo": tcb["strata_5_full_repo"],
            "violations": tcb["violations"],
            "self_test": st,
        },
        "pins_and_exports": pins,
        "text_hygiene": hygiene,
        "sha256sums": sums,
    }
    out = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out, encoding="utf-8", newline="\n")
    sys.stdout.write(out)
    if args.strict and not overall_ok:
        return 1
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
