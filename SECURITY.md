# Security Policy

## Scope

`GrpcGoCodeCert` (`grpc-go-codecert`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched historical CVEs and
protocol invariants in `grpc/grpc-go` pinned read-only at release tag
`v1.86.0` (commit `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, `Apache-2.0`).

All six historical advisory cases (`H01`–`H06`), two boundary/validation mutants
(`M01`–`M02`), and four disjoint Harbor seeds (`S1`–`S4`) target publicly
disclosed, upstream-remediated vulnerabilities or defensive invariants already
enforced in `grpc/grpc-go v1.86.0`. This repository contains zero live exploit
payloads, zero crash/DoS generators against third-party systems, and zero
unpatched zero-day disclosures (`status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`,
`auto_embargo_latched: false`).

## Reporting Upstream `grpc-go` Vulnerabilities

For information on gRPC Security Policy and reporting potential security issues,
please see [gRPC CVE Process](https://github.com/grpc/proposal/blob/master/P4-grpc-cve-process.md).

- **Upstream Security Policy & CVE Process:** https://github.com/grpc/proposal/blob/master/P4-grpc-cve-process.md
- **Upstream Security Advisories:** https://github.com/grpc/grpc-go/security
- **Upstream Repository:** https://github.com/grpc/grpc-go

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream `grpc-go` vulnerability.

## Reporting Issues in This Verification Suite

For issues in the Lean 4 specifications, proofs, Pure-Go (`CGO_ENABLED=0`)
parity harnesses, or audit scripts in this repository, please contact Jordan D.
Endres via https://jordanendres.com or open an issue on this repository once
published.
