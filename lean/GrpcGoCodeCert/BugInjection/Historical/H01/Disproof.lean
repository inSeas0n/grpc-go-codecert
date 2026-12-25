/-
  H01 (`CVE-2026-33186` / `GHSA-p77j-4mvh-x3m3`): Disproof of pre-patch optional-leading-slash routing
  (`server.go:1565-1569` reverted from `strings.CutPrefix(sm, "/")` to optional `if sm[0] == '/'`).
-/
import GrpcGoCodeCert.BugInjection.Historical.H01.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H01

open GrpcGoCodeCert.Spec

/-- Reverted pre-CVE-2026-33186 `:path` check: strips leading `'/'` only if present. -/
def grpcValidMethodPathReverted (path : List Nat) : Bool :=
  match path with
  | [] => false
  | b :: rest =>
    if decide (b = 47) then grpcContainsSlash rest else grpcContainsSlash (b :: rest)

theorem h01_reverted_accepts_attack :
    grpcValidMethodPathReverted h01AttackPath = true := rfl

/-- Disproof: reverted `:path` routing violates Tier-1 `PathRoutingSafe`. -/
theorem h01_reverted_violates_spec :
    ¬ PathRoutingSafe h01AttackPath (grpcValidMethodPathReverted h01AttackPath) := by
  intro hsafe
  have hex := hsafe h01_reverted_accepts_attack
  cases hex with
  | intro rest hpair =>
    cases hpair.1

end GrpcGoCodeCert.BugInjection.Historical.H01
