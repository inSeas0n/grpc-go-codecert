#!/usr/bin/env python3
"""Comprehensive verification and hygiene test suite for GrpcGoCodeCert (`grpc/grpc-go v1.86.0`)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess

from scripts.build_comparator import compute_comparator_hash
from scripts.trust_audit import audit_boundary, run_self_test
from scripts.verify_all import (
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_COMMIT,
    EXPECTED_CORE_SHA256,
    EXPECTED_CORE_VERSION,
    EXPECTED_GOLDEN_SHA256,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_TOTAL_VECTORS,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_PIN_COUNT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_AXIOMS,
    classify_axiom_bucket,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "grpc-go-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
}

WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Users|Anti" + r"gravity)"
    + r"|/mnt/[a-z]/(?:Users|Anti" + r"gravity)"
    + r"|AppData[/\\]Local[/\\]Temp"
    + r"|\b" + "jd" + "end" + r"\b)",
    re.IGNORECASE,
)

FORBIDDEN_BRAND_LABELS = (
    "Google " + "Research",
    "Anthro" + "pic",
    "NATURE " + "2-COL",
    "Nature " + "Preprint PDF",
    "analytica" + ".gg",
)

CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")


def sha256_lf(p: pathlib.Path) -> tuple[str, int]:
    norm = p.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def test_upstream_pin_and_live_sha256() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_repo"] == "https://github.com/grpc/grpc-go"
    assert pin["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert pin["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert pin["license"] == "Apache-2.0"
    assert pin["language"] == "go"
    assert pin["pinned_files_count"] == EXPECTED_UPSTREAM_PIN_COUNT
    assert len(pin["file_sha256"]) == EXPECTED_UPSTREAM_PIN_COUNT

    up_dir = REPO_ROOT / "third_party" / "grpc-go"
    if up_dir.is_dir():
        for rel, exp_sha in pin["file_sha256"].items():
            got_sha, _ = sha256_lf(up_dir / rel)
            assert got_sha == exp_sha, f"Upstream pin drift on {rel}"


def test_constellation_core_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["version"] == EXPECTED_CORE_VERSION
    assert pin["tag_commit"] == EXPECTED_CORE_COMMIT
    assert pin["sha256"] == EXPECTED_CORE_SHA256
    assert pin["excluded_from_tier1_tcb"] is True
    for pillar in (
        "ConstellationCore.Protocol",
        "ConstellationCore.ByteSec",
        "ConstellationCore.CertComb",
        "ConstellationCore.WireJson",
        "ConstellationCore.PairwiseWitness",
    ):
        assert pillar in pin["pillars_consumed"]
    vendor_path = REPO_ROOT / pin["vendored_path"]
    raw = vendor_path.read_bytes()
    assert b"\r" not in raw, "ConstellationCoreSingle.lean must stay LF-clean"
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256


def test_verify_axioms_and_challenge_zero_choice() -> None:
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")

    per_mod: dict[str, list[int]] = {}
    for line in va_txt.splitlines():
        m = re.match(r"^/-- info: '([^']+)'\s+(.*)\s+-/$", line.strip())
        if not m:
            continue
        fq, msg = m.group(1), m.group(2)
        for bad in FORBIDDEN_AXIOMS:
            assert bad not in msg, f"Disallowed axiom {bad} in {fq}: {msg}"
        pair = per_mod.setdefault(classify_axiom_bucket(fq), [0, 0])
        if "does not depend on any axioms" in msg:
            pair[0] += 1
        else:
            assert msg == "depends on axioms: [propext]", f"Unexpected axiom set in {fq}: {msg}"
            pair[1] += 1

    assert {k: (v[0], v[1]) for k, v in per_mod.items()} == EXPECTED_MODULE_AXIOMS

    for line in ch_txt.splitlines():
        m = re.match(r"^/-- info: '([^']+)'\s+(.*)\s+-/$", line.strip())
        if not m:
            continue
        for bad in FORBIDDEN_AXIOMS:
            assert bad not in m.group(2), f"Disallowed axiom {bad} in Challenge.lean: {line}"

    # Verify per-module splits in docs/REPORT.md match VerifyAxioms.lean
    rep_txt = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    for mod, (z, p) in EXPECTED_MODULE_AXIOMS.items():
        short = mod.split(".")[-1]
        assert f"| `{short}` | {z} | {p} | {z + p} |" in rep_txt, f"Missing/drifted axiom table row for {short}"


def test_comparator_mirror_and_palomar_hash() -> None:
    c1 = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    c2 = json.loads((REPO_ROOT / "comparator" / "grpc-go-codecert.json").read_text(encoding="utf-8"))
    assert c1 == c2
    assert c1["solution_module"] == "GrpcGoCodeCert"
    assert c1["challenge_module"] == "Challenge"
    assert c1["lean_toolchain"] == "leanprover/lean4:v4.37.0"
    assert c1["permitted_axioms"] == ["propext"]
    assert c1["comparator_hash"] == compute_comparator_hash(REPO_ROOT)

    ch_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    ch_pins = re.findall(r"#print axioms\s+([A-Za-z0-9_.']+)", ch_txt)
    assert c1["theorem_names"] == ch_pins
    assert len(ch_pins) == 43

    for rel, exp_sha in c1["file_sha256"].items():
        got_sha, _ = sha256_lf(REPO_ROOT / rel)
        assert got_sha == exp_sha, f"comparator file_sha256 drift on {rel}"


def test_formalization_yaml_v04_contract() -> None:
    fy_txt = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")
    assert 'version: "v0.4"' in fy_txt and 'name: "GrpcGoCodeCert"' in fy_txt
    assert 'lean_version: "4.37.0"' in fy_txt
    assert "mathlib_used: false" in fy_txt
    assert "pure_init: true" in fy_txt
    assert "lean_pos_files: 38" in fy_txt
    assert "lean_neg_files: 10" in fy_txt
    assert f"golden_vectors: {EXPECTED_TOTAL_VECTORS}" in fy_txt
    assert "sorry_count: 0" in fy_txt
    assert '- "propext"' in fy_txt
    assert "https://github.com/pmhayden/passive-quantum-memory" in fy_txt
    sources_part, related_part = fy_txt.split("related_formalizations:", 1)
    assert "2611.21749" not in sources_part
    assert "2611.21749" in related_part
    decls = re.findall(r'declaration:\s*"([^"]+)"\s*\n\s*file:\s*"([^"]+)"', fy_txt)
    assert len(decls) == 9
    for decl, frel in decls:
        leaf = decl.split(".")[-1]
        src_txt = (REPO_ROOT / frel).read_text(encoding="utf-8")
        assert re.search(rf"\btheorem\s+{re.escape(leaf)}\b", src_txt), f"Missing {decl}"


def test_negative_controls_lowercase_ntfs_safe() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    files = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(files) == 10
    assert [n for n in files if n.startswith("Neg")] == []
    assert all(n.startswith("neg_") for n in files)


def test_golden_vectors_and_cross_doc_count_lock() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    gv_sha, _ = sha256_lf(gv_path)
    assert gv_sha == EXPECTED_GOLDEN_SHA256
    gv = json.loads(gv_path.read_text(encoding="utf-8"))
    assert gv["total_vectors"] == EXPECTED_TOTAL_VECTORS
    assert len(gv["vectors"]) == EXPECTED_TOTAL_VECTORS

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert str(EXPECTED_TOTAL_VECTORS) in txt, f"Golden vector count {EXPECTED_TOTAL_VECTORS} missing from {doc_rel}"


def test_go_parity_and_cve_reintro_and_hf_exports() -> None:
    pr = json.loads((REPO_ROOT / "artifacts" / "go_parity_receipt.json").read_text(encoding="utf-8"))
    assert pr["verdict"] == "PASS_EXACT_PARITY"
    assert pr["ok"] is True
    assert pr["alpn_h2_positive_control_ok"] is True
    assert pr["cgo_enabled"] is False
    assert pr["inline_reimplementations"] == 0
    assert pr["total_vectors"] == EXPECTED_TOTAL_VECTORS
    assert pr["agreed_vectors"] == EXPECTED_TOTAL_VECTORS
    assert pr["agreement_rate"] == 1.0
    assert pr["pearson_r"] == 1.0
    assert pr["golden_vectors_sha256"] == EXPECTED_GOLDEN_SHA256

    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rc_r = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 8
    assert rc_r["live_repo_unchanged"] is True
    assert len(rc_r["cases"]) == 8
    assert all(c["verdict"] == "PASS_BUG_CAUGHT" for c in rc_r["cases"])

    assert hf["schema_version"] == "hf-bug-injection-export-v1.3"
    assert hf["language"] == "go"
    assert hf["row_count"] == 8
    assert [r["bug_id"] for r in hf["rows"]] == [c["case_id"] for c in rc_r["cases"]]
    for row, scase in zip(hf["rows"], spec["cases"], strict=True):
        assert row["bug_id"] == scase["case_id"]
        assert row["witness_token"] == scase["expected_witness_token"]
        p_sha, _ = sha256_lf(REPO_ROOT / row["patch"])
        d_sha = hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest()
        assert row["patch_sha256"] == scase["patch_sha256"] == p_sha == d_sha
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["embargo_status"] == "clear_public_patched_upstream"

    # Strict Harbor seed disjointness
    assert seeds["seed_count"] == 4
    core_advs = {r["advisory_id"] for r in hf["rows"]}
    seed_advs = {s["advisory_id"] for s in seeds["seeds"]}
    core_files = {f for r in hf["rows"] for f in r["target_files"]}
    seed_files = {f for s in seeds["seeds"] for f in s["target_files"]}
    assert not (core_advs & seed_advs)
    assert not (core_files & seed_files)

    # Check all 8 patches cleanly apply against immutable third_party/grpc-go if present
    up_dir = REPO_ROOT / "third_party" / "grpc-go"
    if up_dir.is_dir():
        for row in hf["rows"]:
            res = subprocess.run(
                ["git", "-C", str(up_dir), "apply", "--check", str(REPO_ROOT / row["patch"])],
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 0, f"git apply --check failed on {row['patch']}: {res.stderr}"


def test_dual_tcb_self_test_and_rc_bridge() -> None:
    st = run_self_test()
    assert st["ok"] is True
    assert st["checks_passed"] == st["checks_total"] == 10
    for key in (
        "reject_unsafe_after_slash_star_string_literal",
        "reject_compact_go_unsafe_and_cgo_import",
        "reject_compile_error_mirage",
        "reject_silent_pass_mirage",
        "reject_python_eval_after_string_literal",
        "anti_goodhart_vendor_excluded",
    ):
        assert st["checks"][key] is True

    live = audit_boundary(REPO_ROOT)
    disk = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert live["ok"] is True
    assert live["tier1_gate_pass"] is True
    assert live["anti_goodhart_vendor_excluded"] is True
    assert live["violations"] == []
    assert live["strata_4_project_owned"] == disk["strata_4_project_owned"]
    assert live["strata_5_full_repo"] == disk["strata_5_full_repo"]

    # Zero-residual bridge against rc_trust_boundary_receipt.json
    rc_tb = json.loads((REPO_ROOT / "artifacts" / "rc_trust_boundary_receipt.json").read_text(encoding="utf-8"))
    rc_total = int(rc_tb["total_loc"])
    bridge = live["rc_bridge_components"]
    assert rc_total + bridge["python_docstring_lines"] + bridge["go_safe_host_loc"] == live["strata_5_full_repo"]["full_repo_total_loc"]


def test_security_md_budgets_hygiene_and_zero_leaks() -> None:
    sec = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "third_party/" not in sec
    assert "https://github.com/grpc/proposal/blob/master/P4-grpc-cve-process.md" in sec

    assert len((REPO_ROOT / "llms.txt").read_bytes()) <= 2560
    assert len((REPO_ROOT / "AGENTS.md").read_bytes()) <= 2048

    va_rep = json.loads((REPO_ROOT / "artifacts" / "verify_all_report.json").read_text(encoding="utf-8"))
    assert "elapsed_sec" not in json.dumps(va_rep)
    assert va_rep["ok"] is True

    skip_dirs = {".git", ".lake", ".pytest_cache", ".ruff_cache", ".venv", "__pycache__", "third_party"}
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        if any(part in skip_dirs for part in p.relative_to(REPO_ROOT).parts):
            continue
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p.relative_to(REPO_ROOT)}"
        txt = raw.decode("utf-8", errors="replace")
        assert not WORKSTATION_PATH_RE.search(txt), f"Workstation path leak in {p.relative_to(REPO_ROOT)}"
        for lbl in FORBIDDEN_BRAND_LABELS:
            assert lbl not in txt, f"Forbidden label {lbl!r} in {p.relative_to(REPO_ROOT)}"
        for slug in CODECERT_SLUG_RE.findall(txt):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Unallowlisted sibling slug {slug!r} in {p.relative_to(REPO_ROOT)}"
