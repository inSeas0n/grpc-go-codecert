/-
  H04 (`CVE-2026-84445` / `GHSA-2v4p-qf9q-27wj`): Disproof of pre-patch missing `:authority`/`host`
  handling (`internal/transport/http2_server.go:524-529` & `internal/xds/server/routing.go:65-68`).
-/
import GrpcGoCodeCert.BugInjection.Historical.H04.NonVacuity

namespace GrpcGoCodeCert.BugInjection.Historical.H04

open GrpcGoCodeCert.Spec
open ConstellationCore.PairwiseWitness

/-- Reverted pre-CVE-2026-84445 check: rejects duplicates and renames `host`, but admits
    requests with neither `:authority` nor `host` (passing `effAuthCount = 0` to xDS `authority[0]`). -/
def grpcCheckAuthorityHeadersReverted (tags : List Nat) : GrpcAuthorityResult :=
  let noDup := checkAllNatPairs grpcAuthHostNoDupPair tags
  let authCnt := grpcCountTag GRPC_TAG_AUTHORITY tags
  let hostCnt := grpcCountTag GRPC_TAG_HOST tags
  if !noDup then
    { accepted := false, effAuthCount := authCnt, effHostCount := hostCnt }
  else if decide (authCnt = 1) then
    { accepted := true, effAuthCount := 1, effHostCount := 0 }
  else if decide (hostCnt = 1) then
    { accepted := true, effAuthCount := 1, effHostCount := 0 }
  else
    -- Reverted CVE-2026-84445: accepts stream with 0 authorities
    { accepted := true, effAuthCount := 0, effHostCount := 0 }

/-- Primary disproof: reverted transport admits missing `:authority`+`host`, violating `AuthorityHeaderSafe`. -/
theorem h04_reverted_violates_spec :
    ¬ AuthorityHeaderSafe
        (grpcCountTag GRPC_TAG_AUTHORITY h04MissingBothTags)
        (grpcCountTag GRPC_TAG_HOST h04MissingBothTags)
        (grpcCheckAuthorityHeadersReverted h04MissingBothTags).effAuthCount
        (grpcCheckAuthorityHeadersReverted h04MissingBothTags).effHostCount
        (grpcCheckAuthorityHeadersReverted h04MissingBothTags).accepted := by
  intro hsafe
  have h := hsafe rfl
  cases h.2.2.2.1

/-- Second-clause disproof: reverted transport delivers `effAuthCount = 0`, tripping xDS `routing.go:66` (`authority[0]` OOB). -/
theorem h04_reverted_violates_xds_routing_clause :
    (grpcCheckAuthorityHeadersReverted h04MissingBothTags).accepted = true ∧
    grpcXdsRoutingAuthoritySafe (grpcCheckAuthorityHeadersReverted h04MissingBothTags).effAuthCount = false :=
  ⟨rfl, rfl⟩

end GrpcGoCodeCert.BugInjection.Historical.H04
