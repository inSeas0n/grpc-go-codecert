#!/usr/bin/env python3
"""Anti-mirage Pure-Go witness runner with COMPILE_ERROR_NOT_WITNESS guard and white-box cleanup."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys

BUILD_FAIL_PATTERNS = (
    "[build failed]",
    "[setup failed]",
    "cannot find package",
    "build constraints exclude all Go files",
    "syntax error:",
    "imported and not used",
    "undefined:",
    "cannot use ",
    "not enough arguments",
    "too many arguments",
    "redeclared in this block",
)

WITNESS_TOKEN_RE = re.compile(r"WITNESS_[A-Z0-9_]+")


def classify_go_test_output(rc: int, combined: str) -> tuple[int, str, bool]:
    """Detect build/setup failures and scrub WITNESS_* tokens to prevent compile-error mirages."""
    is_build_fail = any(pat in combined for pat in BUILD_FAIL_PATTERNS)
    if is_build_fail:
        scrubbed = WITNESS_TOKEN_RE.sub("<SCRUBBED_ON_BUILD_FAIL>", combined)
        return 2, f"COMPILE_ERROR_NOT_WITNESS\n{scrubbed}", True
    return rc, combined, False


def build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "CGO_ENABLED": "0",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOWORK": "off",
            "HTTP_PROXY": "",
            "HTTPS_PROXY": "",
            "http_proxy": "",
            "https_proxy": "",
            "NO_PROXY": "127.0.0.1,localhost",
            "CUDA_VISIBLE_DEVICES": "-1",
            "CONNECTOME_DISABLE_LEDGER": "1",
            "HIPPO_TELEMETRY": "0",
            "PYTHONUTF8": "1",
            "ELAN_NO_UPDATE": "1",
        }
    )
    if extra:
        env.update(extra)
    return env


def _run_harness_test(repo_root: pathlib.Path, test_regex: str, env: dict[str, str], timeout: int) -> tuple[int, str, bool]:
    cwd = repo_root / "harness"
    cmd = ["go", "test", "-mod=readonly", "-v", "-count=1", ".", "-run", test_regex]
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    return classify_go_test_output(proc.returncode, combined)


def _run_whitebox_test(
    repo_root: pathlib.Path,
    test_regex: str,
    wb_src: str,
    wb_pkg: str,
    env: dict[str, str],
    timeout: int,
) -> tuple[int, str, bool]:
    if not wb_src or not wb_pkg:
        return 2, "COMPILE_ERROR_NOT_WITNESS: missing --wb-src or --wb-pkg", True
    src_path = (repo_root / wb_src).resolve()
    mod_root = (repo_root / "third_party" / "grpc-go").resolve()
    pkg_dir = (mod_root / wb_pkg).resolve()
    dst_path = pkg_dir / src_path.name
    if not src_path.is_file():
        return 2, f"COMPILE_ERROR_NOT_WITNESS: missing whitebox source {wb_src}", True
    if not pkg_dir.is_dir():
        return 2, f"COMPILE_ERROR_NOT_WITNESS: missing target pkg {wb_pkg}", True
    shutil.copy2(src_path, dst_path)
    try:
        pkg_rel = "./" + wb_pkg.strip("/").replace("\\", "/")
        cmd = [
            "go",
            "test",
            "-mod=readonly",
            "-tags",
            "grpc_go_whitebox",
            "-v",
            "-count=1",
            pkg_rel,
            "-run",
            test_regex,
        ]
        proc = subprocess.run(
            cmd,
            cwd=mod_root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        return classify_go_test_output(proc.returncode, combined)
    finally:
        dst_path.unlink(missing_ok=True)


def run_witness(
    repo_root: pathlib.Path,
    mode: str,
    test_regex: str,
    wb_src: str = "",
    wb_pkg: str = "",
    wb_test_regex: str = "",
    golden_json: str = "",
    parity_out: str = "",
    timeout: int = 600,
) -> tuple[int, str, bool]:
    extra_env: dict[str, str] = {}
    if golden_json:
        gp = pathlib.Path(golden_json)
        if not gp.is_absolute():
            gp = (repo_root / gp).resolve()
        extra_env["GRPC_GO_GOLDEN_JSON"] = str(gp)
    if parity_out:
        po = pathlib.Path(parity_out)
        if not po.is_absolute():
            po = (repo_root / po).resolve()
        if mode == "harness":
            extra_env["GRPC_GO_PARITY_REPORT_1A"] = str(po)
        else:
            extra_env["GRPC_GO_WB_PARITY_OUT"] = str(po)

    env = build_env(extra_env)

    if mode == "harness":
        return _run_harness_test(repo_root, test_regex, env, timeout)

    if mode == "whitebox":
        return _run_whitebox_test(repo_root, test_regex, wb_src, wb_pkg, env, timeout)

    if mode == "dual":
        rc1, out1, bf1 = _run_harness_test(repo_root, test_regex, env, timeout)
        rc2, out2, bf2 = _run_whitebox_test(repo_root, wb_test_regex or test_regex, wb_src, wb_pkg, env, timeout)
        combined = out1 + "\n" + out2
        if bf1 or bf2:
            scrubbed = WITNESS_TOKEN_RE.sub("<SCRUBBED_ON_BUILD_FAIL>", combined)
            if not scrubbed.startswith("COMPILE_ERROR_NOT_WITNESS"):
                scrubbed = f"COMPILE_ERROR_NOT_WITNESS\n{scrubbed}"
            return 2, scrubbed, True
        if rc1 == 0 and rc2 == 0:
            return 0, combined, False
        if (rc1 == 0) != (rc2 == 0):
            scrubbed = WITNESS_TOKEN_RE.sub("<SCRUBBED_ON_PARTIAL_DUAL>", combined)
            return 1, f"PARTIAL_DUAL_WITNESS_PASS (rc1={rc1}, rc2={rc2})\n{scrubbed}", False
        return rc1, combined, False

    return 2, f"COMPILE_ERROR_NOT_WITNESS: unsupported mode {mode}", True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Anti-mirage Pure-Go witness runner for GrpcGoCodeCert")
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--mode", choices=("harness", "whitebox", "dual"), required=True)
    parser.add_argument("--test-regex", required=True)
    parser.add_argument("--wb-src", default="")
    parser.add_argument("--wb-pkg", default="")
    parser.add_argument("--wb-test-regex", default="")
    parser.add_argument("--golden-json", default="")
    parser.add_argument("--parity-out", default="")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)

    rc, out, _is_build_fail = run_witness(
        repo_root=pathlib.Path(args.repo_root).resolve(),
        mode=args.mode,
        test_regex=args.test_regex,
        wb_src=args.wb_src,
        wb_pkg=args.wb_pkg,
        wb_test_regex=args.wb_test_regex,
        golden_json=args.golden_json,
        parity_out=args.parity_out,
        timeout=args.timeout,
    )
    sys.stdout.write(out)
    if out and not out.endswith("\n"):
        sys.stdout.write("\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
