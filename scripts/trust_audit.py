#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB & Go/Lean/Python Literal-Aware Trust-Boundary Auditor for GrpcGoCodeCert."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import re
import sys
import tempfile
import tokenize

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.run_go_witness import classify_go_test_output  # noqa: E402

VENDOR_CANON_REL = "lean/Vendor/ConstellationCoreSingle.lean"
TIER1_REL = "lean/GrpcGoCodeCert/Spec/SecuritySpec.lean"

LEAN_FORBIDDEN_RE = re.compile(
    r"\b(?:sorry|sorryAx|admit|native_decide|grind|unsafe|partial)\b"
    r"|@\[[^\]]*\b(?:implemented_by|extern)\b"
)
LEAN_AXIOM_DECL_RE = re.compile(r"^\s*(?:private\s+)?axiom\b", re.MULTILINE)
LEAN_THEOREM_DECL_RE = re.compile(r"^\s*(private\s+)?(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)", re.MULTILINE)

GO_LINKNAME_RE = re.compile(r"//go:linkname\b")
FORBIDDEN_GO_IMPORTS = {"unsafe", "C"}
FORBIDDEN_PY_CALLS = {"eval", "exec", "__import__"}
FORBIDDEN_PY_MODULES = {"ctypes"}


def strip_go_comments(src: str) -> tuple[str, list[str]]:
    """Strip Go // and /* */ comments while tracking "...", `...`, and '...' literals."""
    out: list[str] = []
    directives: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            comment = src[start:i]
            if comment.startswith("//go:"):
                directives.append(comment)
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    return "".join(out), directives


def tokenize_go_and_directives(src: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Lex Go source tracking "...", `...`, '...', //, and /* */ comments into (kind, value) tokens."""
    tokens: list[tuple[str, str]] = []
    directives: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            comment = src[start:i]
            if comment.startswith("//go:"):
                directives.append(comment)
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    buf.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
                buf.append(c)
            tokens.append(("STRING", "".join(buf)))
            continue
        if ch == "`":
            i += 1
            start = i
            while i < n and src[i] != "`":
                i += 1
            tokens.append(("STRING", src[start:i]))
            i = min(n, i + 1)
            continue
        if ch == "'":
            i += 1
            buf_r: list[str] = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    buf_r.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
                buf_r.append(c)
            tokens.append(("RUNE", "".join(buf_r)))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            tokens.append(("IDENT", src[start:i]))
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens, directives


def scan_go_forbidden(src: str) -> list[str]:
    """Scan Go source for forbidden 'unsafe', 'C' (cgo) imports (double-quoted or backtick) and //go:linkname."""
    tokens, directives = tokenize_go_and_directives(src)
    violations: list[str] = []
    for d in directives:
        if GO_LINKNAME_RE.search(d):
            violations.append(f"forbidden_go_directive:{d.strip()}")
    idx = 0
    total = len(tokens)
    while idx < total:
        kind, val = tokens[idx]
        if kind == "IDENT" and val == "import":
            j = idx + 1
            if j < total and tokens[j] == ("PUNCT", "("):
                j += 1
                while j < total and tokens[j] != ("PUNCT", ")"):
                    if tokens[j][0] == "STRING" and tokens[j][1] in FORBIDDEN_GO_IMPORTS:
                        violations.append(f"forbidden_go_import:{tokens[j][1]}")
                    j += 1
                idx = j + 1
                continue
            if j < total and (tokens[j][0] == "IDENT" or tokens[j] == ("PUNCT", ".")):
                j += 1
            if j < total and tokens[j][0] == "STRING" and tokens[j][1] in FORBIDDEN_GO_IMPORTS:
                violations.append(f"forbidden_go_import:{tokens[j][1]}")
            idx = j + 1
            continue
        idx += 1
    return violations


def strip_lean_comments_and_strings(src: str, preserve_strings: bool = False) -> str:
    """Strip Lean -- and nested /- ... -/ comments while respecting string and single-line char literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            end_idx = -1
            if i + 2 < n and src[i + 1] not in ("\\", "\n", "'") and src[i + 2] == "'":
                end_idx = i + 3
            elif i + 3 < n and src[i + 1] == "\\" and src[i + 2] != "\n" and src[i + 3] == "'":
                end_idx = i + 4
            if end_idx != -1:
                out.append(src[i:end_idx] if preserve_strings else "''")
                i = end_idx
                continue
        if ch == '"':
            out.append(ch if preserve_strings else '""')
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    if preserve_strings:
                        out.append(c)
                        out.append(src[i + 1])
                    i += 2
                    continue
                if preserve_strings:
                    out.append(c)
                i += 1
                if c == '"':
                    break
            continue
        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "-" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_forbidden(src: str) -> list[str]:
    stripped = strip_lean_comments_and_strings(src, preserve_strings=False)
    violations: list[str] = []
    for m in LEAN_FORBIDDEN_RE.finditer(stripped):
        violations.append(f"forbidden_lean_token:{m.group(0)}")
    for _ in LEAN_AXIOM_DECL_RE.finditer(stripped):
        violations.append("forbidden_lean_axiom_decl")
    return violations


def scan_python_forbidden(src: str) -> list[str]:
    """Zero-exemption Python tokenize scanner catching eval/exec/__import__/ctypes outside strings/comments."""
    violations: list[str] = []
    try:
        tokens = [
            tok
            for tok in tokenize.generate_tokens(io.StringIO(src).readline)
            if tok.type not in (
                tokenize.COMMENT,
                tokenize.STRING,
                tokenize.NL,
                tokenize.NEWLINE,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENCODING,
                tokenize.ENDMARKER,
            )
        ]
    except tokenize.TokenError:
        return ["python_tokenize_error"]

    for idx, tok in enumerate(tokens):
        if tok.type == tokenize.NAME and tok.string in FORBIDDEN_PY_CALLS:
            prev_is_dot = idx > 0 and tokens[idx - 1].type == tokenize.OP and tokens[idx - 1].string == "."
            next_is_lparen = idx + 1 < len(tokens) and tokens[idx + 1].type == tokenize.OP and tokens[idx + 1].string == "("
            if not prev_is_dot and next_is_lparen:
                violations.append(f"forbidden_python_call:{tok.string}")
        if (
            tok.type == tokenize.NAME
            and tok.string in ("import", "from")
            and idx + 1 < len(tokens)
            and tokens[idx + 1].type == tokenize.NAME
            and tokens[idx + 1].string in FORBIDDEN_PY_MODULES
        ):
            violations.append(f"forbidden_python_import:{tokens[idx + 1].string}")
    return violations


def count_nonempty_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def count_python_loc_and_docstrings(src: str) -> tuple[int, int]:
    """Count total non-comment/non-blank Python lines and non-blank triple-quoted docstring lines."""
    total_nonblank_noncomment = 0
    for line in src.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            total_nonblank_noncomment += 1

    docstring_lines = 0
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
        prev_type = tokenize.INDENT
        for tok in tokens:
            if (
                tok.type == tokenize.STRING
                and (tok.string.startswith('"""') or tok.string.startswith("'''"))
                and prev_type in (tokenize.INDENT, tokenize.NEWLINE, tokenize.NL, tokenize.ENCODING, tokenize.DEDENT)
            ):
                docstring_lines += sum(1 for ln in tok.string.splitlines() if ln.strip())
            if tok.type not in (tokenize.NL, tokenize.COMMENT):
                prev_type = tok.type
    except tokenize.TokenError:
        pass
    return total_nonblank_noncomment, docstring_lines


def count_lean_theorems(src: str) -> tuple[int, int]:
    """Return (public_theorems, private_theorems) over comment-and-string-stripped Lean source."""
    stripped = strip_lean_comments_and_strings(src, preserve_strings=False)
    pub = 0
    priv = 0
    for m in LEAN_THEOREM_DECL_RE.finditer(stripped):
        if m.group(1):
            priv += 1
        else:
            pub += 1
    return pub, priv


def audit_boundary(repo_root: pathlib.Path, tier1_max_pct: float = 5.0) -> dict:
    """Compute Anti-Goodhart Dual-TCB (4-strata owned + 5-strata full repo) and zero-unsafe scans."""
    per_file: dict[str, dict] = {}
    violations: list[str] = []

    tier1_loc = 0
    tier2_loc = 0
    disjoint_proof_loc = 0
    safe_host_go_loc = 0
    safe_host_py_loc = 0
    py_docstring_loc = 0
    vendored_canon_loc = 0
    vendored_canon_raw_lines = 0

    project_pub_theorems = 0
    project_priv_theorems = 0
    vendored_pub_theorems = 0
    vendored_priv_theorems = 0

    lean_root = repo_root / "lean"
    if lean_root.is_dir():
        for p in sorted(lean_root.rglob("*.lean")):
            rel = p.relative_to(repo_root).as_posix()
            if "/.lake/" in f"/{rel}" or rel.startswith("lean/neg/"):
                continue
            raw = p.read_text(encoding="utf-8")
            stripped = strip_lean_comments_and_strings(raw, preserve_strings=True)
            loc = count_nonempty_lines(stripped)
            pub_t, priv_t = count_lean_theorems(raw)

            f_viols = scan_lean_forbidden(raw)
            if f_viols:
                violations.extend(f"{rel}:{v}" for v in f_viols)

            if rel == VENDOR_CANON_REL:
                stratum = "stratum_5_vendored_canon"
                vendored_canon_loc += loc
                vendored_canon_raw_lines = len(raw.splitlines())
                vendored_pub_theorems += pub_t
                vendored_priv_theorems += priv_t
            elif rel == TIER1_REL:
                stratum = "stratum_1_tier1_spec"
                tier1_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t
            elif rel.startswith("lean/GrpcGoCodeCert/Spec/"):
                stratum = "stratum_2_tier2_models"
                tier2_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t
            else:
                stratum = "stratum_3_disjoint_proofs"
                disjoint_proof_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t

            per_file[rel] = {
                "lang": "lean",
                "stratum": stratum,
                "loc": loc,
                "raw_lines": len(raw.splitlines()),
                "public_theorems": pub_t,
                "private_theorems": priv_t,
                "violations": f_viols,
            }

    harness_root = repo_root / "harness"
    if harness_root.is_dir():
        for p in sorted(harness_root.rglob("*.go")):
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            stripped, _ = strip_go_comments(raw)
            loc = count_nonempty_lines(stripped)
            f_viols = scan_go_forbidden(raw)
            if f_viols:
                violations.extend(f"{rel}:{v}" for v in f_viols)
            safe_host_go_loc += loc
            per_file[rel] = {
                "lang": "go",
                "stratum": "stratum_4_safe_host",
                "loc": loc,
                "raw_lines": len(raw.splitlines()),
                "violations": f_viols,
            }

    for py_dir_name in ("scripts", "tests"):
        py_dir = repo_root / py_dir_name
        if not py_dir.is_dir():
            continue
        for p in sorted(py_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            loc, doc_loc = count_python_loc_and_docstrings(raw)
            py_viols = scan_python_forbidden(raw)
            if py_viols:
                violations.extend(f"{rel}:{v}" for v in py_viols)
            safe_host_py_loc += loc
            py_docstring_loc += doc_loc
            per_file[rel] = {
                "lang": "python",
                "stratum": "stratum_4_safe_host",
                "loc": loc,
                "docstring_lines": doc_loc,
                "raw_lines": len(raw.splitlines()),
                "violations": py_viols,
            }

    safe_host_total_loc = safe_host_go_loc + safe_host_py_loc
    verified_lean_loc = tier2_loc + disjoint_proof_loc
    project_owned_total_loc = tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_total_loc
    full_repo_total_loc = project_owned_total_loc + vendored_canon_loc

    tier1_owned_pct = round((100.0 * tier1_loc / project_owned_total_loc), 4) if project_owned_total_loc else 100.0
    tier1_full_pct = round((100.0 * tier1_loc / full_repo_total_loc), 4) if full_repo_total_loc else 100.0
    tier1_gate_pass = (
        (project_owned_total_loc > 0)
        and (20 * tier1_loc <= project_owned_total_loc)
        and (tier1_owned_pct <= tier1_max_pct)
    )

    vendor_pin_ok = True
    vendor_pin_path = repo_root / "artifacts" / "constellation_core_pin.json"
    vendor_file_path = repo_root / VENDOR_CANON_REL
    if vendor_pin_path.is_file() and vendor_file_path.is_file():
        pin = json.loads(vendor_pin_path.read_text(encoding="utf-8"))
        actual_sha = hashlib.sha256(vendor_file_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if actual_sha != pin.get("sha256"):
            vendor_pin_ok = False
            violations.append(f"vendored_canon_sha256_mismatch:{actual_sha}")

    ok = bool(tier1_gate_pass and vendor_pin_ok and len(violations) == 0)

    return {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "ok": ok,
        "anti_goodhart_vendor_excluded": True,
        "tier1_max_pct": tier1_max_pct,
        "tier1_gate_pass": tier1_gate_pass,
        "vendor_pin_ok": vendor_pin_ok,
        "files_scanned": len(per_file),
        "strata_4_project_owned": {
            "tier1_spec_loc": tier1_loc,
            "tier2_model_loc": tier2_loc,
            "disjoint_proof_lean_loc": disjoint_proof_loc,
            "verified_lean_loc": verified_lean_loc,
            "safe_host_loc": safe_host_total_loc,
            "safe_host_go_loc": safe_host_go_loc,
            "safe_host_python_loc": safe_host_py_loc,
            "project_owned_total_loc": project_owned_total_loc,
            "tier1_owned_pct": tier1_owned_pct,
            "partition_sum_exact": (tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_total_loc)
            == project_owned_total_loc,
        },
        "strata_5_full_repo": {
            "project_owned_total_loc": project_owned_total_loc,
            "stratum_5_vendored_canon_loc": vendored_canon_loc,
            "stratum_5_vendored_canon_raw_lines": vendored_canon_raw_lines,
            "full_repo_total_loc": full_repo_total_loc,
            "tier1_full_pct_informational": tier1_full_pct,
        },
        "rc_bridge_components": {
            "lean_owned_plus_vendor_loc": tier1_loc + tier2_loc + disjoint_proof_loc + vendored_canon_loc,
            "go_safe_host_loc": safe_host_go_loc,
            "python_total_loc": safe_host_py_loc,
            "python_docstring_lines": py_docstring_loc,
            "python_code_excluding_docstrings": safe_host_py_loc - py_docstring_loc,
        },
        "theorems": {
            "project_owned_public": project_pub_theorems,
            "project_owned_private": project_priv_theorems,
            "project_owned_total": project_pub_theorems + project_priv_theorems,
            "vendored_canon_public": vendored_pub_theorems,
            "vendored_canon_private": vendored_priv_theorems,
            "vendored_canon_total": vendored_pub_theorems + vendored_priv_theorems,
            "repo_pos_theorems_total": project_pub_theorems
            + project_priv_theorems
            + vendored_pub_theorems
            + vendored_priv_theorems,
        },
        "violations": violations,
        "per_file": per_file,
    }


def classify_reintro_verdict(rc_clean: int, rc_mut: int, token_matched: bool, is_bf: bool) -> str:
    if rc_clean != 0:
        return "FAIL_CLEAN_BASELINE"
    if is_bf:
        return "FAIL_COMPILE_ERROR_MIRAGE"
    if rc_mut == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if not token_matched:
        return "FAIL_MISSING_WITNESS_TOKEN"
    return "PASS_BUG_CAUGHT"


def run_self_test() -> dict:
    """Hard-negative falsification tests proving Go/Lean/Python lexers and Anti-Goodhart gates fail closed."""
    checks: dict[str, bool] = {}

    go_slash_star = 'package p\nconst s = "/* not a comment"\nimport "unsafe"\nvar _ = unsafe.Pointer(nil)\n'
    checks["reject_unsafe_after_slash_star_string_literal"] = any("unsafe" in v for v in scan_go_forbidden(go_slash_star))

    compact_samples = [
        'package p\nimport"unsafe"\n',
        'package p\nimport("C")\n',
        "package p\nimport `unsafe`\n",
        "package p\nimport (`C`)\n",
        "package p\n//go:linkname foo runtime.foo\nfunc foo()\n",
    ]
    checks["reject_compact_go_unsafe_and_cgo_import"] = all(len(scan_go_forbidden(s)) > 0 for s in compact_samples)

    go_clean = 'package p\n// unsafe comment\nconst msg = "import \\"unsafe\\" inside string"\nconst raw = `/* backtick */ import "C"`\n'
    checks["accept_clean_go_with_comment_and_string_mentions"] = len(scan_go_forbidden(go_clean)) == 0

    rc, out, is_bf = classify_go_test_output(
        1,
        "# google.golang.org/grpc\n./server.go:10: undefined: foo\nWITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS\nFAIL\t[build failed]\n",
    )
    checks["reject_compile_error_mirage"] = (
        rc == 2
        and is_bf
        and "COMPILE_ERROR_NOT_WITNESS" in out
        and "WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS" not in out
    )

    checks["reject_silent_pass_mirage"] = (
        classify_reintro_verdict(rc_clean=0, rc_mut=0, token_matched=False, is_bf=False)
        == "FAIL_SILENT_PASS_MIRAGE"
    )

    lean_dash_dash = 'def bad : String := "https://example.com -- not a comment" ++ sorry\n'
    checks["reject_lean_sorry_after_dash_dash_string_literal"] = len(scan_lean_forbidden(lean_dash_dash)) > 0

    lean_char_quote = "def c : Char := '\"'\ndef bad : Nat := sorry\n"
    checks["reject_lean_sorry_after_quote_char_literal"] = len(scan_lean_forbidden(lean_char_quote)) > 0

    lean_primed = "theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    checks["reject_lean_hole_after_primed_ident"] = len(scan_lean_forbidden(lean_primed)) > 0

    py_eval_sample = 'x = "eval(1) inside string"\ny = eval("1+1")\n'
    checks["reject_python_eval_after_string_literal"] = len(scan_python_forbidden(py_eval_sample)) > 0

    with tempfile.TemporaryDirectory(prefix="trust_audit_ag_") as td:
        tmp = pathlib.Path(td)
        (tmp / "lean" / "GrpcGoCodeCert" / "Spec").mkdir(parents=True)
        (tmp / "lean" / "GrpcGoCodeCert" / "Proofs").mkdir(parents=True)
        (tmp / "lean" / "Vendor").mkdir(parents=True)
        (tmp / "lean" / "GrpcGoCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def spec_{i} : Prop := True" for i in range(30)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (tmp / "lean" / "GrpcGoCodeCert" / "Proofs" / "P.lean").write_text(
            "\n".join(f"theorem th_{i} : True := trivial" for i in range(470)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (tmp / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v_{i} : Nat := {i}" for i in range(3500)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        ag_rep = audit_boundary(tmp, tier1_max_pct=5.0)
        checks["anti_goodhart_vendor_excluded"] = (
            not ag_rep["ok"]
            and not ag_rep["tier1_gate_pass"]
            and ag_rep["strata_4_project_owned"]["tier1_owned_pct"] == 6.0
            and ag_rep["strata_5_full_repo"]["tier1_full_pct_informational"] < 5.0
        )

    passed = all(checks.values())
    return {
        "ok": passed,
        "passed": passed,
        "checks_passed": sum(1 for v in checks.values() if v),
        "checks_total": len(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GrpcGoCodeCert Anti-Goodhart Dual-TCB Auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("boundary", help="Compute Dual-TCB boundary report")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--tier1-max-pct", type=float, default=5.0)
    p_b.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    p_b.add_argument("--pretty", action="store_true")

    p_st = sub.add_parser("self-test", help="Run hard-negative scanner and Anti-Goodhart self-tests")
    p_st.add_argument("--pretty", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        res = run_self_test()
        sys.stdout.write(json.dumps(res, indent=2 if args.pretty else None) + "\n")
        return 0 if res["ok"] else 1

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = audit_boundary(repo_root, tier1_max_pct=args.tier1_max_pct)
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
