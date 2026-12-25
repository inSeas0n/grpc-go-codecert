/-
  GrpcGoCodeCert — Soundness Proofs for Authz & HTTP/2 Routing (H01, H02, H04)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import GrpcGoCodeCert.Spec.AuthzRoutingSpec

namespace GrpcGoCodeCert.Proofs

open GrpcGoCodeCert.Spec
open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness

/-! ### Helper Lemmas (Zero-Choice Structural Induction) -/

private theorem grpcContainsSlash_sound (bs : List Nat) (h : grpcContainsSlash bs = true) :
    47 ∈ bs := by
  induction bs with
  | nil => cases h
  | cons b rest ih =>
    cases bool_or_cases h with
    | inl hb =>
      have heq : b = 47 := of_decide_eq_true hb
      rw [heq]
      exact List.Mem.head rest
    | inr hrest =>
      exact List.Mem.tail b (ih hrest)

private theorem grpcBytesEq_eq : ∀ (xs ys : List Nat), grpcBytesEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | [], _ :: _, h => by cases h
  | _ :: _, [], h => by cases h
  | a :: xs, b :: ys, h => by
    have hab : a = b := of_decide_eq_true (bool_and_left h)
    have hxy : xs = ys := grpcBytesEq_eq xs ys (bool_and_right h)
    rw [hab, hxy]

private theorem grpcBytesEq_refl (xs : List Nat) : grpcBytesEq xs xs = true := by
  induction xs with
  | nil => rfl
  | cons a tl ih =>
    show (decide (a = a) && grpcBytesEq tl tl) = true
    rw [decide_eq_true rfl, ih]
    rfl

private theorem grpcLowerByte_no_upper (b : Nat) :
    ¬(65 ≤ grpcLowerByte b ∧ grpcLowerByte b ≤ 90) := by
  unfold grpcLowerByte
  cases hlo : decide (65 ≤ b) with
  | false =>
    intro h
    exact (of_decide_eq_false hlo) h.1
  | true =>
    cases hhi : decide (b ≤ 90) with
    | false =>
      intro h
      exact (of_decide_eq_false hhi) h.2
    | true =>
      intro h
      have hge65 : 65 ≤ b := of_decide_eq_true hlo
      have hge97 : 97 ≤ b + 32 := Nat.add_le_add_right hge65 32
      have hle90 : b + 32 ≤ 90 := h.2
      exact Nat.not_lt_of_ge hge97 (Nat.lt_of_le_of_lt hle90 (by decide : 90 < 97))

private theorem grpcLowerBytes_no_upper (xs : List Nat) :
    ∀ b, b ∈ grpcLowerBytes xs → ¬(65 ≤ b ∧ b ≤ 90) := by
  induction xs with
  | nil =>
    intro _ hb
    cases hb
  | cons a tl ih =>
    intro b hb
    cases hb with
    | head => exact grpcLowerByte_no_upper a
    | tail _ hmem => exact ih b hmem

private theorem grpcAuthorityBytes_no_upper :
    ∀ b, b ∈ grpcAuthorityBytes → ¬(65 ≤ b ∧ b ≤ 90) := by
  intro b hb
  cases hb with
  | head => decide
  | tail _ h1 =>
    cases h1 with
    | head => decide
    | tail _ h2 =>
      cases h2 with
      | head => decide
      | tail _ h3 =>
        cases h3 with
        | head => decide
        | tail _ h4 =>
          cases h4 with
          | head => decide
          | tail _ h5 =>
            cases h5 with
            | head => decide
            | tail _ h6 =>
              cases h6 with
              | head => decide
              | tail _ h7 =>
                cases h7 with
                | head => decide
                | tail _ h8 =>
                  cases h8 with
                  | head => decide
                  | tail _ h9 =>
                    cases h9 with
                    | head => decide
                    | tail _ h10 => cases h10

private theorem grpcCountTag_eq_zero_of_ne (tag : Nat) :
    ∀ (xs : List Nat), (∀ b, b ∈ xs → b ≠ tag) → grpcCountTag tag xs = 0
  | [], _ => rfl
  | x :: tl, hne => by
    have hx : x ≠ tag := hne x (List.Mem.head tl)
    have htl : grpcCountTag tag tl = 0 :=
      grpcCountTag_eq_zero_of_ne tag tl (fun b hb => hne b (List.Mem.tail x hb))
    unfold grpcCountTag
    rw [decide_eq_false hx]
    exact htl

private theorem grpcAuthHostNoDupPair_ne_one {b : Nat} (h : grpcAuthHostNoDupPair 1 b = true) :
    b ≠ 1 := by
  intro heq
  rw [heq] at h
  cases h

private theorem grpcAuthHostNoDupPair_ne_two {b : Nat} (h : grpcAuthHostNoDupPair 2 b = true) :
    b ≠ 2 := by
  intro heq
  rw [heq] at h
  cases h

private theorem grpcCountTag_le_one_of_noDup :
    ∀ (tags : List Nat), checkAllNatPairs grpcAuthHostNoDupPair tags = true →
    grpcCountTag GRPC_TAG_AUTHORITY tags ≤ 1 ∧ grpcCountTag GRPC_TAG_HOST tags ≤ 1
  | [], _ => ⟨Nat.zero_le 1, Nat.zero_le 1⟩
  | t :: tl, h => by
    have hmem := checkAllNatPairs_mem_sound grpcAuthHostNoDupPair (t :: tl) h t tl rfl
    have hrow : ∀ b, b ∈ tl → grpcAuthHostNoDupPair t b = true := hmem.1
    have ih := grpcCountTag_le_one_of_noDup tl hmem.2
    refine ⟨?_, ?_⟩
    · unfold grpcCountTag
      cases ht1 : decide (t = GRPC_TAG_AUTHORITY) with
      | false =>
        exact ih.1
      | true =>
        have ht : t = 1 := of_decide_eq_true ht1
        have hzero : grpcCountTag GRPC_TAG_AUTHORITY tl = 0 :=
          grpcCountTag_eq_zero_of_ne GRPC_TAG_AUTHORITY tl (fun b hb => by
            have hp := hrow b hb
            rw [ht] at hp
            exact grpcAuthHostNoDupPair_ne_one hp)
        rw [hzero]
        exact Nat.le_refl 1
    · unfold grpcCountTag
      cases ht2 : decide (t = GRPC_TAG_HOST) with
      | false =>
        exact ih.2
      | true =>
        have ht : t = 2 := of_decide_eq_true ht2
        have hzero : grpcCountTag GRPC_TAG_HOST tl = 0 :=
          grpcCountTag_eq_zero_of_ne GRPC_TAG_HOST tl (fun b hb => by
            have hp := hrow b hb
            rw [ht] at hp
            exact grpcAuthHostNoDupPair_ne_two hp)
        rw [hzero]
        exact Nat.le_refl 1

/-! ### H01 (`CVE-2026-33186`) Theorems -/

/-- Universal soundness of `grpcValidMethodPath` against Tier-1 `PathRoutingSafe`. -/
theorem h01_validMethodPath_sound (path : List Nat) :
    PathRoutingSafe path (grpcValidMethodPath path) := by
  intro hacc
  cases path with
  | nil => cases hacc
  | cons b rest =>
    have hb : b = 47 := of_decide_eq_true (bool_and_left hacc)
    have hslash : 47 ∈ rest := grpcContainsSlash_sound rest (bool_and_right hacc)
    exact ⟨rest, congrArg (fun x => x :: rest) hb, hslash⟩

/-- Any non-empty `:path` lacking a leading `'/'` (47) is unconditionally rejected. -/
theorem h01_validMethodPath_rejects_no_leading_slash (b : Nat) (rest : List Nat) (hne : b ≠ 47) :
    grpcValidMethodPath (b :: rest) = false := by
  show (decide (b = 47) && grpcContainsSlash rest) = false
  rw [decide_eq_false hne]
  rfl

/-- An empty `:path` is unconditionally rejected. -/
theorem h01_validMethodPath_rejects_empty :
    grpcValidMethodPath [] = false := rfl

/-! ### H02 (`CVE-2026-84303`) Theorems -/

/-- Universal soundness of `grpcNormalizeRbacHeader` against Tier-1 `RbacHeaderNormSafe`. -/
theorem h02_normalizeRbacHeader_sound (rawKey : List Nat) :
    RbacHeaderNormSafe (grpcLowerBytes rawKey) (grpcNormalizeRbacHeader rawKey).normKey
      (grpcNormalizeRbacHeader rawKey).rejected := by
  unfold RbacHeaderNormSafe grpcNormalizeRbacHeader
  cases hsch : grpcBytesEq (grpcLowerBytes rawKey) grpcSchemeBytes with
  | true =>
    refine ⟨fun _ => rfl, fun hrej => by cases hrej⟩
  | false =>
    cases hpfx : isPrefixOf grpcPrefixBytes (grpcLowerBytes rawKey) with
    | true =>
      refine ⟨fun _ => rfl, fun hrej => by cases hrej⟩
    | false =>
      cases hhost : grpcBytesEq (grpcLowerBytes rawKey) grpcHostBytes with
      | true =>
        refine ⟨?_, ?_⟩
        · intro hbad
          cases hbad with
          | inl heq =>
            change grpcLowerBytes rawKey = grpcSchemeBytes at heq
            rw [heq] at hsch
            cases hsch
          | inr hpf =>
            change isPrefixOf grpcPrefixBytes (grpcLowerBytes rawKey) = true at hpf
            rw [hpf] at hpfx
            cases hpfx
        · intro _
          exact ⟨grpcAuthorityBytes_no_upper, fun _ => rfl⟩
      | false =>
        refine ⟨?_, ?_⟩
        · intro hbad
          cases hbad with
          | inl heq =>
            change grpcLowerBytes rawKey = grpcSchemeBytes at heq
            rw [heq] at hsch
            cases hsch
          | inr hpf =>
            change isPrefixOf grpcPrefixBytes (grpcLowerBytes rawKey) = true at hpf
            rw [hpf] at hpfx
            cases hpfx
        · intro _
          refine ⟨grpcLowerBytes_no_upper rawKey, ?_⟩
          intro hheq
          change grpcLowerBytes rawKey = grpcHostBytes at hheq
          rw [hheq] at hhost
          cases hhost

/-- Mixed-case `":Scheme"` is rejected by `grpcNormalizeRbacHeader` (gRFC A41). -/
theorem h02_normalizeRbacHeader_rejects_mixed_scheme :
    (grpcNormalizeRbacHeader [58, 83, 99, 104, 101, 109, 101]).rejected = true := rfl

/-- Mixed-case `"GRPC-Timeout"` is rejected by `grpcNormalizeRbacHeader` (gRFC A41). -/
theorem h02_normalizeRbacHeader_rejects_mixed_grpc_prefix :
    (grpcNormalizeRbacHeader [71, 82, 80, 67, 45, 84, 105, 109, 101, 111, 117, 116]).rejected = true := rfl

/-- Mixed-case `"Host"` is canonicalized to `":authority"`. -/
theorem h02_normalizeRbacHeader_rewrites_mixed_host :
    grpcNormalizeRbacHeader [72, 111, 115, 116] =
      { rejected := false, normKey := grpcAuthorityBytes } := rfl

/-- Mixed-case DENY rule `"X-Role": "admin"` denies incoming HTTP/2 lowercase `"x-role": "admin"`. -/
theorem h02_denyPolicy_blocks_mixed_case_header :
    grpcRbacDenyPolicyAllows
      [88, 45, 82, 111, 108, 101]
      [120, 45, 114, 111, 108, 101]
      [97, 100, 109, 105, 110]
      [97, 100, 109, 105, 110] = false := rfl

/-! ### H04 (`CVE-2026-84445`) Theorems -/

/-- Universal soundness of `grpcCheckAuthorityHeaders` against Tier-1 `AuthorityHeaderSafe`. -/
theorem h04_checkAuthorityHeaders_sound (tags : List Nat) :
    AuthorityHeaderSafe
      (grpcCountTag GRPC_TAG_AUTHORITY tags)
      (grpcCountTag GRPC_TAG_HOST tags)
      (grpcCheckAuthorityHeaders tags).effAuthCount
      (grpcCheckAuthorityHeaders tags).effHostCount
      (grpcCheckAuthorityHeaders tags).accepted := by
  unfold AuthorityHeaderSafe grpcCheckAuthorityHeaders
  cases hnd : checkAllNatPairs grpcAuthHostNoDupPair tags with
  | false =>
    intro hacc
    cases hacc
  | true =>
    have hle := grpcCountTag_le_one_of_noDup tags hnd
    cases ha1 : decide (grpcCountTag GRPC_TAG_AUTHORITY tags = 1) with
    | true =>
      intro _
      exact ⟨hle.1, hle.2, Or.inl (of_decide_eq_true ha1), rfl, rfl⟩
    | false =>
      cases hh1 : decide (grpcCountTag GRPC_TAG_HOST tags = 1) with
      | true =>
        intro _
        exact ⟨hle.1, hle.2, Or.inr (of_decide_eq_true hh1), rfl, rfl⟩
      | false =>
        intro hacc
        cases hacc

/-- Every request accepted by `grpcCheckAuthorityHeaders` satisfies xDS `routing.go:66` (`len(authority) > 0`). -/
theorem h04_accepted_implies_xds_routing_safe (tags : List Nat)
    (hacc : (grpcCheckAuthorityHeaders tags).accepted = true) :
    grpcXdsRoutingAuthoritySafe (grpcCheckAuthorityHeaders tags).effAuthCount = true := by
  have hs := h04_checkAuthorityHeaders_sound tags hacc
  unfold grpcXdsRoutingAuthoritySafe
  rw [hs.2.2.2.1]
  rfl

/-- Requests with neither `:authority` nor `host` headers are rejected (CVE-2026-84445). -/
theorem h04_checkAuthorityHeaders_rejects_missing_both :
    (grpcCheckAuthorityHeaders [GRPC_TAG_OTHER, GRPC_TAG_OTHER]).accepted = false := rfl

/-- Requests with duplicate `:authority` headers are rejected (gRFC A41 / RFC 7230 §5.4). -/
theorem h04_checkAuthorityHeaders_rejects_dup_authority :
    (grpcCheckAuthorityHeaders [GRPC_TAG_AUTHORITY, GRPC_TAG_AUTHORITY]).accepted = false := rfl

end GrpcGoCodeCert.Proofs
