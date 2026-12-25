#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB & Go/Lean/Python Literal-Aware Trust-Boundary Auditor for GrpcGoCodeCert."""

from __future__ import annotations

import argparse
import ast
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
_LEAN_MOD_PREFIX = (
    r"(?:@\[[^\]]*\]\s*|(?:(?:private|protected|local|scoped|noncomputable|unsafe|partial)\s+))*"
)
LEAN_AXIOM_DECL_RE = re.compile(r"\baxiom\b")
LEAN_THEOREM_DECL_RE = re.compile(
    rf"^[ \t]*({_LEAN_MOD_PREFIX})(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)",
    re.MULTILINE,
)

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
                    nxt = src[i + 1]
                    if nxt == "x" and i + 3 < n:
                        try:
                            buf.append(chr(int(src[i + 2 : i + 4], 16)))
                            i += 4
                            continue
                        except ValueError:
                            pass
                    elif nxt == "u" and i + 5 < n:
                        try:
                            buf.append(chr(int(src[i + 2 : i + 6], 16)))
                            i += 6
                            continue
                        except ValueError:
                            pass
                    elif nxt == "U" and i + 9 < n:
                        try:
                            buf.append(chr(int(src[i + 2 : i + 10], 16)))
                            i += 10
                            continue
                        except ValueError:
                            pass
                    elif nxt in "01234567" and i + 3 < n and all(d in "01234567" for d in src[i + 1 : i + 4]):
                        buf.append(chr(int(src[i + 1 : i + 4], 8)))
                        i += 4
                        continue
                    simple_esc = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", '"': '"'}
                    buf.append(simple_esc.get(nxt, nxt))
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


def _strip_lean_range(
    src: str,
    start: int,
    preserve_strings: bool,
    stop_at_rbrace: bool = False,
) -> tuple[str, int]:
    """Scan Lean source stripping comments and non-interpolated string text while preserving `{...}` interpolations."""
    out: list[str] = []
    i = start
    n = len(src)
    brace_depth = 0
    while i < n:
        ch = src[i]
        if stop_at_rbrace:
            if ch == "{":
                brace_depth += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                if brace_depth == 0:
                    return "".join(out), i + 1
                brace_depth -= 1
                out.append(ch)
                i += 1
                continue
        if ch == "«":
            end_g = src.find("»", i + 1)
            if end_g != -1:
                span = src[i : end_g + 1]
                out.append(span if preserve_strings else "«»" + ("\n" * span.count("\n")))
                i = end_g + 1
                continue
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
        if ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            hashes = j - (i + 1)
            if hashes >= 1 and j < n and src[j] == '"':
                closer = '"' + ("#" * hashes)
                end_pos = src.find(closer, j + 1)
                if end_pos != -1:
                    raw_span = src[i : end_pos + len(closer)]
                    if preserve_strings:
                        out.append(raw_span)
                    else:
                        out.append('""' + ("\n" * raw_span.count("\n")))
                    i = end_pos + len(closer)
                    continue
        if ch == '"':
            k = i - 1
            while k >= 0 and src[k] in (" ", "\t"):
                k -= 1
            is_interp = k >= 1 and src[k] == "!" and (src[k - 1].isalnum() or src[k - 1] == "_")
            if is_interp:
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
                    if c == '"':
                        if preserve_strings:
                            out.append(c)
                        i += 1
                        break
                    if c == "{":
                        inner, next_i = _strip_lean_range(
                            src, i + 1, preserve_strings=preserve_strings, stop_at_rbrace=True
                        )
                        if preserve_strings:
                            out.append("{")
                            out.append(inner)
                            out.append("}")
                        else:
                            out.append(" {")
                            out.append(inner)
                            out.append("} ")
                        i = next_i
                        continue
                    if preserve_strings:
                        out.append(c)
                    elif c == "\n":
                        out.append("\n")
                    i += 1
                continue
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
                elif c == "\n":
                    out.append("\n")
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
    return "".join(out), i


def strip_lean_comments_and_strings(src: str, preserve_strings: bool = False) -> str:
    """Strip Lean -- and nested /- ... -/ comments while respecting string, raw string, char, and s!"{...}" literals."""
    text, _ = _strip_lean_range(src, 0, preserve_strings=preserve_strings, stop_at_rbrace=False)
    return text


def scan_lean_forbidden(src: str) -> list[str]:
    stripped = strip_lean_comments_and_strings(src, preserve_strings=False)
    violations: list[str] = []
    for m in LEAN_FORBIDDEN_RE.finditer(stripped):
        violations.append(f"forbidden_lean_token:{m.group(0)}")
    for _ in LEAN_AXIOM_DECL_RE.finditer(stripped):
        violations.append("forbidden_lean_axiom_decl")
    return violations


def _extract_target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
        return names
    return []


def _iter_binding_pairs(target: ast.AST, value: ast.AST) -> list[tuple[str, ast.AST]]:
    if isinstance(target, ast.Name):
        return [(target.id, value)]
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
        if len(target.elts) == len(value.elts):
            pairs: list[tuple[str, ast.AST]] = []
            for t_elt, v_elt in zip(target.elts, value.elts, strict=True):
                pairs.extend(_iter_binding_pairs(t_elt, v_elt))
            return pairs
    return []


def _resolve_forbidden_expr(
    expr: ast.AST,
    builtins_aliases: set[str],
    forbidden_func_aliases: dict[str, str],
) -> str | None:
    if isinstance(expr, ast.Name):
        if expr.id in FORBIDDEN_PY_CALLS:
            return expr.id
        return forbidden_func_aliases.get(expr.id)
    if (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id in builtins_aliases
        and expr.attr in FORBIDDEN_PY_CALLS
    ):
        return expr.attr
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.slice, ast.Constant)
        and isinstance(expr.slice.value, str)
        and expr.slice.value in FORBIDDEN_PY_CALLS
    ):
        if isinstance(expr.value, ast.Name) and expr.value.id in builtins_aliases:
            return expr.slice.value
        if (
            isinstance(expr.value, ast.Attribute)
            and expr.value.attr == "__dict__"
            and isinstance(expr.value.value, ast.Name)
            and expr.value.value.id in builtins_aliases
        ):
            return expr.slice.value
    return None


def scan_python_forbidden(src: str) -> list[str]:
    """Zero-exemption Python AST scanner catching eval/exec/__import__ (incl. builtins.*) and ctypes imports."""
    violations: list[str] = []
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ["python_syntax_error"]

    builtins_aliases: set[str] = {"builtins", "__builtins__"}
    importlib_aliases: set[str] = {"importlib"}
    import_module_aliases: set[str] = set()
    forbidden_func_aliases: dict[str, str] = {}
    bindings: list[tuple[str, ast.AST]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod in FORBIDDEN_PY_MODULES:
                    violations.append(f"forbidden_python_import:{alias.name}")
                if alias.name == "builtins":
                    builtins_aliases.add(alias.asname or "builtins")
                if alias.name == "importlib":
                    importlib_aliases.add(alias.asname or "importlib")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root_mod = mod.split(".", 1)[0] if mod else ""
            if root_mod in FORBIDDEN_PY_MODULES:
                violations.append(f"forbidden_python_import:{mod}")
            elif mod == "builtins":
                for alias in node.names:
                    if alias.name in FORBIDDEN_PY_CALLS:
                        local_name = alias.asname or alias.name
                        forbidden_func_aliases[local_name] = alias.name
                        violations.append(f"forbidden_python_import:builtins.{alias.name}")
            elif mod == "importlib":
                for alias in node.names:
                    if alias.name == "import_module":
                        import_module_aliases.add(alias.asname or "import_module")
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                bindings.extend(_iter_binding_pairs(tgt, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            bindings.extend(_iter_binding_pairs(node.target, node.value))

    changed = True
    while changed:
        changed = False
        for name, val in bindings:
            if isinstance(val, ast.Name) and val.id in builtins_aliases and name not in builtins_aliases:
                builtins_aliases.add(name)
                changed = True
            if isinstance(val, ast.Name) and val.id in importlib_aliases and name not in importlib_aliases:
                importlib_aliases.add(name)
                changed = True
            if (
                (isinstance(val, ast.Name) and val.id in import_module_aliases)
                or (
                    isinstance(val, ast.Attribute)
                    and val.attr == "import_module"
                    and isinstance(val.value, ast.Name)
                    and val.value.id in importlib_aliases
                )
            ) and name not in import_module_aliases:
                import_module_aliases.add(name)
                changed = True
            resolved = _resolve_forbidden_expr(val, builtins_aliases, forbidden_func_aliases)
            if resolved and name not in forbidden_func_aliases:
                forbidden_func_aliases[name] = resolved
                changed = True

    def _check_import_module_args(call: ast.Call) -> None:
        mod_arg: ast.AST | None = call.args[0] if call.args else None
        if mod_arg is None:
            for kw in call.keywords:
                if kw.arg == "name":
                    mod_arg = kw.value
                    break
        if (
            isinstance(mod_arg, ast.Constant)
            and isinstance(mod_arg.value, str)
            and mod_arg.value.split(".", 1)[0] in FORBIDDEN_PY_MODULES
        ):
            violations.append(f"forbidden_python_import:{mod_arg.value}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            resolved_func = _resolve_forbidden_expr(func, builtins_aliases, forbidden_func_aliases)
            if resolved_func:
                prefix = "builtins." if not isinstance(func, ast.Name) else ""
                violations.append(f"forbidden_python_call:{prefix}{resolved_func}")
            elif isinstance(func, ast.Name):
                if func.id in import_module_aliases:
                    _check_import_module_args(node)
                elif func.id == "getattr" and len(node.args) >= 2:
                    a0, a1 = node.args[0], node.args[1]
                    if (
                        isinstance(a0, ast.Name)
                        and a0.id in builtins_aliases
                        and isinstance(a1, ast.Constant)
                        and isinstance(a1.value, str)
                        and a1.value in FORBIDDEN_PY_CALLS
                    ):
                        violations.append(f"forbidden_python_call:builtins.{a1.value}")
            elif isinstance(func, ast.Attribute):
                if func.attr == "import_module":
                    _check_import_module_args(node)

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
        mods = m.group(1) or ""
        if re.search(r"\bprivate\b", mods):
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

    go_escaped_samples = [
        'package p\nimport "\\x75nsafe"\n',
        'package p\nimport "\\u0075nsafe"\n',
        'package p\nimport "\\x43"\n',
    ]
    checks["reject_go_escaped_unsafe_and_cgo_import"] = all(len(scan_go_forbidden(s)) > 0 for s in go_escaped_samples)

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

    checks["reject_python_multi_import_ctypes"] = any(
        "ctypes" in v for v in scan_python_forbidden("import os, ctypes\n")
    )

    builtins_samples = [
        'import builtins\nbuiltins.eval("1+1")\n',
        'import builtins\nbuiltins.exec("x = 1")\n',
        'import builtins\nbuiltins.__import__("os")\n',
        'import builtins as b\nb.eval("1")\n',
        'from builtins import eval as ev\nev("1")\n',
        '__builtins__["exec"]("x = 1")\n',
        'import builtins\nb = builtins\nb.eval("1+1")\n',
        'import builtins\nbuiltins.__dict__["eval"]("1+1")\n',
        'f: object = eval\nf("1+1")\n',
        '(e,) = (eval,)\ne("1+1")\n',
        'a = eval\nb = a\nb("1+1")\n',
    ]
    checks["reject_python_builtins_eval_exec_import"] = all(
        len(scan_python_forbidden(s)) > 0 for s in builtins_samples
    )

    py_importlib_samples = [
        'from importlib import import_module\nimport_module("ctypes")\n',
        'import importlib\nimportlib.import_module(name="ctypes")\n',
    ]
    checks["reject_python_importlib_ctypes"] = all(
        len(scan_python_forbidden(s)) > 0 for s in py_importlib_samples
    )

    py_clean_sample = 's = "import os, ctypes; builtins.eval(1)"\nobj.eval()\n'
    checks["accept_clean_python_method_eval_and_strings"] = len(scan_python_forbidden(py_clean_sample)) == 0

    lean_mod_axioms = [
        "protected axiom bad1 : False\n",
        "local axiom bad2 : False\n",
        "@[simp] axiom bad3 : False\n",
        '@[inline] protected private axiom bad4 : Nat\n',
        "namespace X axiom bad5 : False end X\n",
    ]
    checks["reject_lean_modifier_and_attr_axiom"] = all(
        "forbidden_lean_axiom_decl" in scan_lean_forbidden(s) for s in lean_mod_axioms
    )

    lean_french_quote = 'def «"» : Nat := 0\ntheorem evil : False := sorry\n'
    checks["reject_lean_sorry_after_french_quote_ident"] = len(scan_lean_forbidden(lean_french_quote)) > 0

    lean_interp_samples = [
        'def bad : String := s!"val={sorry}"\n',
        'def bad_ws : String := s! "{(sorry : Nat)}"\n',
        'def bad2 : String := m!"nested {s!"inner {admit}"}"\n',
        'def bad3 : String := r#"\\"# ++ sorry\n',
    ]
    checks["reject_lean_interpolated_string_sorry"] = all(
        len(scan_lean_forbidden(s)) > 0 for s in lean_interp_samples
    )

    lean_interp_clean = 'def ok : String := s!"sorry literal {1 + 1} and \\{sorry}"\ndef r : String := r#"sorry"#\n'
    checks["accept_clean_lean_interpolated_string_literal"] = len(scan_lean_forbidden(lean_interp_clean)) == 0

    lean_mod_theorems = (
        "@[simp] theorem t1 : True := trivial\n"
        "protected theorem t2 : True := trivial\n"
        "local lemma t3 : True := trivial\n"
        "@[simp] private theorem t4 : True := trivial\n"
        "private\ntheorem t5 : True := trivial\n"
    )
    checks["count_lean_protected_local_attr_theorems"] = count_lean_theorems(lean_mod_theorems) == (3, 2)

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
