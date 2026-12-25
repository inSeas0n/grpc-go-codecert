# AGENTS.md — GrpcGoCodeCert

Repo: `grpc-go-codecert` (`v1.0.0`, Pure-Init Lean `4.37.0` + Pure-Go `CGO_ENABLED=0` verification of `grpc/grpc-go v1.86.0`, `a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a`, consuming `ConstellationCore v1.5.0` across 6 pillars).

## Invariants

- **Read-Only Upstream:** Never edit `third_party/grpc-go/`. Apply `patches/{H01..H06,M01,M02}.diff` and `harness/whitebox/*_test.go` (`grpc_go_whitebox`) strictly inside disposable TempDirs (`-mod=readonly`, `CGO_ENABLED=0`, `GOWORK=off`, `GOPROXY=off`).
- **Zero-Choice Lean:** Build under `lean/` (`-DwarningAsError=true -Dwarn.sorry=true`); keep `0` Mathlib/`sorryAx`/`native_decide`/`grind`/`Classical.choice`/`Quot.sound` across all `74` public project theorems (`71 [] + 3 [propext]`, `43` Palomar pins, `10/10` neg controls). Never edit `lean/Vendor/ConstellationCoreSingle.lean` (`v1.5.0`).
- **Dual-TCB & Safe Host:** Keep Tier-1 (`SecuritySpec.lean`) `<= 5.0%` of project-owned LOC (`32 / 5,783 = 0.5533%`, excluding `Vendor/`). Keep `0` Go `"unsafe"`, `"C"`, or `//go:linkname` and `0` Python `eval`/`exec`/`ctypes`.
- **Embargo Wall:** If `scripts/audit_live_grpc_go.py` latches `auto_embargo_latched: true`, emit `0` HF rows, keep `0` remotes, and follow `SECURITY.md`.

## Verification Commands (Run from Repository Root)

```bash
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -mod=readonly -v -count=1 .)
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty
python3 -m scripts.trust_audit self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
sha256sum -c SHA256SUMS.txt
```
