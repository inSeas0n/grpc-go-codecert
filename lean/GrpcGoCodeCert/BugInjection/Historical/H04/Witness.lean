/-
  H04 (`CVE-2026-84445` / `GHSA-2v4p-qf9q-27wj`): Witness inputs for missing `:authority`/`Host` guard.
-/
import GrpcGoCodeCert.Spec.AuthzRoutingSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H04

open GrpcGoCodeCert.Spec

/-- Valid HTTP/2 HEADERS with single `:authority` (`[0, 1]`). -/
def h04ValidAuthTags : List Nat := [GRPC_TAG_OTHER, GRPC_TAG_AUTHORITY]

/-- Valid HTTP/2 HEADERS with missing `:authority` and single `host` (`[0, 2]`). -/
def h04ValidHostTags : List Nat := [GRPC_TAG_OTHER, GRPC_TAG_HOST]

/-- Malformed HTTP/2 HEADERS missing BOTH `:authority` and `host` (`[0, 0]`). -/
def h04MissingBothTags : List Nat := [GRPC_TAG_OTHER, GRPC_TAG_OTHER]

end GrpcGoCodeCert.BugInjection.Historical.H04
