#!/usr/bin/env python3
"""Offline read-only verification that all 6 targeted grpc-go GHSAs/CVEs are patched at v1.86.0."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.trust_audit import strip_go_comments  # noqa: E402

CHECKS = [
    ("H01_CVE-2026-33186", "server.go", 'strings.CutPrefix(stream.Method(), "/")'),
    ("H02_CVE-2026-84303_rbac", "internal/xds/httpfilter/rbac/rbac.go", "lowerName := strings.ToLower(name)"),
    ("H02_CVE-2026-84303_matcher", "internal/xds/matcher/matcher_header.go", "&HeaderExactMatcher{key: strings.ToLower(key),"),
    ("H03_CVE-2026-84304", "internal/transport/transport.go", "b.compactBacklogLocked(r)"),
    ("H04_CVE-2026-84445_transport", "internal/transport/http2_server.go", '"no host or :authority header present"'),
    ("H04_CVE-2026-84445_routing", "internal/xds/server/routing.go", '"no :authority header present"'),
    ("H05_GHSA-c8wq-grc8-qgrw", "internal/transport/http2_server.go", "streamRegistered := false"),
    ("H06_CVE-2023-44487", "server.go", "streamQuota := newHandlerQuota(s.opts.maxConcurrentStreams)"),
    ("M01_MaxRecvMsgSize", "rpc_util.go", "if int(length) > maxReceiveMessageSize {"),
    ("M02_ValidatePair", "internal/metadata/metadata.go", "if msg[i] < 0x20 || msg[i] > 0x7E {"),
]


def audit_live(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "grpc-go"
    results: dict[str, bool] = {}
    if up.is_dir():
        for name, rel, needle in CHECKS:
            p = up / rel
            if p.is_file():
                code, _ = strip_go_comments(p.read_text(encoding="utf-8", errors="replace"))
                results[name] = needle in code
            else:
                results[name] = False
    else:
        for name, _, _ in CHECKS:
            results[name] = False

    patched_ok = all(results.values())
    embargo = not patched_ok
    return {
        "schema_version": "grpc-go-live-audit-v1",
        "ok": patched_ok,
        "upstream_repo": "https://github.com/grpc/grpc-go",
        "upstream_tag": "v1.86.0",
        "upstream_commit": "a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a",
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if patched_ok else "EMBARGO_UNPATCHED_OR_MISSING",
        "auto_embargo_latched": embargo,
        "ghsa_patched_verified": patched_ok,
        "checks_passed": sum(1 for v in results.values() if v),
        "checks_total": len(results),
        "checks": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline live-source audit for grpc/grpc-go v1.86.0")
    ap.add_argument("repo_root", nargs="?", default=".")
    ap.add_argument("--write", default="", help="Optional JSON output path (default: stdout only)")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = audit_live(repo_root)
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
