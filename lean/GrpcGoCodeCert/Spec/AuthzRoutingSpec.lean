/-
  GrpcGoCodeCert — Tier-2 Authz & HTTP/2 Routing Models (H01, H02, H04)
  Grounded in `grpc/grpc-go v1.86.0`:
    - `server.go:1565-1576` (`(*Server).handleStream` `:path` CutPrefix + LastIndex)
    - `internal/xds/httpfilter/rbac/rbac.go:171-192` (`normalizeHeaderMatcher`)
    - `internal/xds/matcher/matcher_header.go:58-260` (`strings.ToLower(key)`)
    - `internal/transport/http2_server.go:484-529` & `internal/xds/server/routing.go:65-68`
-/
import Vendor.ConstellationCoreSingle
import GrpcGoCodeCert.Spec.SecuritySpec

namespace GrpcGoCodeCert.Spec

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness

/-! ### H01 (`CVE-2026-33186`): gRPC `:path` Leading-Slash & Service/Method Validation -/

/-- Returns `true` iff byte list contains ASCII `'/'` (47). -/
def grpcContainsSlash : List Nat → Bool
  | [] => false
  | b :: rest => decide (b = 47) || grpcContainsSlash rest

/-- Exact Pure-Init model of `server.go:1565-1574` (`strings.CutPrefix(path, "/")` + `strings.LastIndex(sm, "/") != -1`). -/
def grpcValidMethodPath (path : List Nat) : Bool :=
  match path with
  | [] => false
  | b :: rest => decide (b = 47) && grpcContainsSlash rest

/-! ### H02 (`CVE-2026-84303`): xDS RBAC Header Name Lowercasing & A41 Validation -/

/-- ASCII uppercase `'A'..'Z'` (`65..90`) to lowercase `'a'..'z'` (`97..122`). -/
def grpcLowerByte (b : Nat) : Nat :=
  if decide (65 ≤ b) && decide (b ≤ 90) then b + 32 else b

/-- ASCII lowercasing over a byte list (`strings.ToLower` on ASCII header keys). -/
def grpcLowerBytes : List Nat → List Nat
  | [] => []
  | b :: rest => grpcLowerByte b :: grpcLowerBytes rest

/-- Constructive structural byte-list equality (zero `Classical.choice`). -/
def grpcBytesEq : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | a :: xs, b :: ys => decide (a = b) && grpcBytesEq xs ys

/-- `":scheme"` in ASCII bytes. -/
def grpcSchemeBytes : List Nat := [58, 115, 99, 104, 101, 109, 101]

/-- `"grpc-"` in ASCII bytes. -/
def grpcPrefixBytes : List Nat := [103, 114, 112, 99, 45]

/-- `"host"` in ASCII bytes. -/
def grpcHostBytes : List Nat := [104, 111, 115, 116]

/-- `":authority"` in ASCII bytes. -/
def grpcAuthorityBytes : List Nat := [58, 97, 117, 116, 104, 111, 114, 105, 116, 121]

/-- Normalized xDS RBAC header matcher outcome (`internal/xds/httpfilter/rbac/rbac.go:171-192`). -/
structure GrpcRbacNormResult where
  rejected : Bool
  normKey : List Nat
  deriving Repr, DecidableEq

/-- Exact model of `normalizeHeaderMatcher` (`rbac.go:171-192`). -/
def grpcNormalizeRbacHeader (rawKey : List Nat) : GrpcRbacNormResult :=
  match grpcBytesEq (grpcLowerBytes rawKey) grpcSchemeBytes with
  | true => { rejected := true, normKey := grpcLowerBytes rawKey }
  | false =>
    match isPrefixOf grpcPrefixBytes (grpcLowerBytes rawKey) with
    | true => { rejected := true, normKey := grpcLowerBytes rawKey }
    | false =>
      match grpcBytesEq (grpcLowerBytes rawKey) grpcHostBytes with
      | true => { rejected := false, normKey := grpcAuthorityBytes }
      | false => { rejected := false, normKey := grpcLowerBytes rawKey }

/-- Exact model of `HeaderExactMatcher.Match` after canonical key lowercasing (`matcher_header.go:58-70`).
    Incoming HTTP/2 metadata keys are always lowercase; returns `false` if rule is rejected or header absent. -/
def grpcRbacExactMatch (rawPolicyKey incomingLowerKey policyVal incomingVal : List Nat) (invert : Bool) : Bool :=
  let norm := grpcNormalizeRbacHeader rawPolicyKey
  if norm.rejected then
    false
  else if grpcBytesEq norm.normKey incomingLowerKey then
    let eq := grpcBytesEq incomingVal policyVal
    if invert then !eq else eq
  else
    false

/-- DENY-policy enforcement: returns `true` iff RPC is authorized (not matched by DENY rule). -/
def grpcRbacDenyPolicyAllows (rawPolicyKey incomingLowerKey policyVal incomingVal : List Nat) : Bool :=
  let norm := grpcNormalizeRbacHeader rawPolicyKey
  if norm.rejected then
    false
  else
    !(grpcRbacExactMatch rawPolicyKey incomingLowerKey policyVal incomingVal false)

/-! ### H04 (`CVE-2026-84445`): HTTP/2 `:authority` & `host` A41 Normalization and Empty Guard -/

/-- Header tag encoding for HTTP/2 HEADERS frames: `0 = other`, `1 = :authority`, `2 = host`. -/
def GRPC_TAG_OTHER : Nat := 0
def GRPC_TAG_AUTHORITY : Nat := 1
def GRPC_TAG_HOST : Nat := 2

/-- Pairwise uniqueness predicate for `ConstellationCore.PairwiseWitness.checkAllNatPairs`:
    forbids two `:authority` (`1,1`) or two `host` (`2,2`) headers at distinct indices `i < j`. -/
def grpcAuthHostNoDupPair (a b : Nat) : Bool :=
  !(decide (a = 1) && decide (b = 1)) && !(decide (a = 2) && decide (b = 2))

/-- Count occurrences of a header tag in an HTTP/2 HEADERS list. -/
def grpcCountTag (tag : Nat) : List Nat → Nat
  | [] => 0
  | t :: rest =>
    match decide (t = tag) with
    | true => 1 + grpcCountTag tag rest
    | false => grpcCountTag tag rest

/-- Outcome of HTTP/2 `:authority`/`host` validation (`http2_server.go:484-529`). -/
structure GrpcAuthorityResult where
  accepted : Bool
  effAuthCount : Nat
  effHostCount : Nat
  deriving Repr, DecidableEq

/-- Exact model of `http2Server.operateHeaders` `:authority` / `host` validation + A41 rename/discard
    + CVE-2026-84445 missing-authority early abort (`http2_server.go:484-529`). -/
def grpcCheckAuthorityHeaders (tags : List Nat) : GrpcAuthorityResult :=
  match checkAllNatPairs grpcAuthHostNoDupPair tags with
  | false =>
    { accepted := false, effAuthCount := grpcCountTag GRPC_TAG_AUTHORITY tags, effHostCount := grpcCountTag GRPC_TAG_HOST tags }
  | true =>
    match decide (grpcCountTag GRPC_TAG_AUTHORITY tags = 1) with
    | true =>
      -- ":authority" present -> discard "host" (A41)
      { accepted := true, effAuthCount := 1, effHostCount := 0 }
    | false =>
      match decide (grpcCountTag GRPC_TAG_HOST tags = 1) with
      | true =>
        -- ":authority" missing, "host" present -> rename "host" to ":authority" (A41)
        { accepted := true, effAuthCount := 1, effHostCount := 0 }
      | false =>
        -- CVE-2026-84445: neither ":authority" nor "host" present -> HTTP 400 / codes.Internal early abort
        { accepted := false, effAuthCount := 0, effHostCount := 0 }

/-- Defensive xDS server routing guard (`internal/xds/server/routing.go:65-68`):
    checks `len(authority) > 0` before indexing `authority[0]`. -/
def grpcXdsRoutingAuthoritySafe (effAuthCount : Nat) : Bool :=
  decide (0 < effAuthCount)

end GrpcGoCodeCert.Spec
