/-
  GrpcGoCodeCert — Soundness Proofs for Wire Framing & Metadata Validation (M01, M02)
  Consumes `ConstellationCore.WireJson`, `ConstellationCore.ByteSec`, `ConstellationCore.CertComb`, and `ConstellationCore.CryptoPrim`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import GrpcGoCodeCert.Spec.WireMetadataSpec

namespace GrpcGoCodeCert.Proofs

open GrpcGoCodeCert.Spec
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim

/-! ### M01 (`MaxRecvMsgSize`) Theorems -/

/-- Universal soundness of `grpcRecvMsgHeaderValid` against Tier-1 `MaxRecvMsgSizeSafe`. -/
theorem m01_recvMsgHeaderValid_sound (hdr : List Nat) (maxLimit : Nat) :
    MaxRecvMsgSizeSafe hdr maxLimit (grpcRecvMsgHeaderValid hdr maxLimit) := by
  intro hacc
  cases hdr with
  | nil => cases hacc
  | cons flag rest =>
    unfold grpcRecvMsgHeaderValid at hacc
    have hleft := bool_and_left hacc
    have hright := bool_and_right hacc
    have hlen : (flag :: rest).length = 5 := of_decide_eq_true (bool_and_left hleft)
    have hflag : flag = 0 ∨ flag = 1 := by
      cases bool_or_cases (bool_and_right hleft) with
      | inl h0 => exact Or.inl (of_decide_eq_true h0)
      | inr h1 => exact Or.inr (of_decide_eq_true h1)
    cases hbe : readBE32 rest with
    | none =>
      rw [hbe] at hright
      cases hright
    | some len =>
      rw [hbe] at hright
      exact ⟨flag, len, hlen, rfl, hflag, hbe, of_decide_eq_true hright⟩

/-- Any well-formed 5-byte gRPC frame header with `msgLen <= maxLimit` is accepted (`WireJson` roundtrip). -/
theorem m01_buildFrameHeader_admits_within_limit (flag msgLen maxLimit : Nat)
    (hflag : flag = 0 ∨ flag = 1) (h32 : msgLen < POW32) (hlim : msgLen ≤ maxLimit) :
    grpcRecvMsgHeaderValid (grpcBuildFrameHeader flag msgLen) maxLimit = true := by
  unfold grpcRecvMsgHeaderValid grpcBuildFrameHeader
  dsimp only
  have hlen : (flag :: writeBE32 msgLen).length = 5 := by
    show (writeBE32 msgLen).length + 1 = 5
    rw [writeBE32_length]
  have hfbool : (decide (flag = 0) || decide (flag = 1)) = true := by
    cases hflag with
    | inl h0 =>
      rw [h0]
      rfl
    | inr h1 =>
      rw [h1]
      rfl
  rw [decide_eq_true hlen, hfbool, readBE32_writeBE32_roundtrip msgLen h32]
  dsimp only
  rw [decide_eq_true hlim]
  rfl

/-- Any 5-byte gRPC frame header with `maxLimit < msgLen < 2^32` is rejected (`codes.ResourceExhausted`). -/
theorem m01_buildFrameHeader_rejects_over_limit (flag msgLen maxLimit : Nat)
    (h32 : msgLen < POW32) (hover : maxLimit < msgLen) :
    grpcRecvMsgHeaderValid (grpcBuildFrameHeader flag msgLen) maxLimit = false := by
  unfold grpcRecvMsgHeaderValid grpcBuildFrameHeader
  dsimp only
  rw [readBE32_writeBE32_roundtrip msgLen h32]
  dsimp only
  rw [decide_eq_false (Nat.not_le_of_gt hover)]
  cases decide ((flag :: writeBE32 msgLen).length = 5) <;>
    cases (decide (flag = 0) || decide (flag = 1)) <;> rfl

/-! ### M02 (`internal/metadata.ValidatePair`) Theorems -/

private theorem grpcIsPrintableAscii_bounds {b : Nat} (h : grpcIsPrintableAscii b = true) :
    32 ≤ b ∧ b ≤ 126 ∧ b ≠ 0 ∧ b ≠ 10 ∧ b ≠ 13 := by
  have hlo : 32 ≤ b := of_decide_eq_true (bool_and_left h)
  have hhi : b ≤ 126 := of_decide_eq_true (bool_and_right h)
  have hne0 : b ≠ 0 := fun h0 => by
    rw [h0] at hlo
    exact Nat.not_lt_of_ge hlo (by decide : 0 < 32)
  have hne10 : b ≠ 10 := fun h10 => by
    rw [h10] at hlo
    exact Nat.not_lt_of_ge hlo (by decide : 10 < 32)
  have hne13 : b ≠ 13 := fun h13 => by
    rw [h13] at hlo
    exact Nat.not_lt_of_ge hlo (by decide : 13 < 32)
  exact ⟨hlo, hhi, hne0, hne10, hne13⟩

private theorem grpcValidateKey_nonempty (key : List Nat) (h : grpcValidateKey key = true) :
    key ≠ [] := by
  cases key with
  | nil => cases h
  | cons _ _ => intro heq; cases heq

/-- Universal soundness of `grpcValidatePair` against Tier-1 `MetadataHeaderSafe`. -/
theorem m02_validatePair_sound (key val : List Nat) :
    MetadataHeaderSafe key val (grpcEndsWithBin key) (grpcValidatePair key val) := by
  intro hacc
  unfold grpcValidatePair at hacc
  cases hk : grpcValidateKey key with
  | false =>
    rw [hk] at hacc
    cases hacc
  | true =>
    rw [hk] at hacc
    refine ⟨grpcValidateKey_nonempty key hk, ?_⟩
    intro hnotbin b hb
    rw [hnotbin] at hacc
    exact grpcIsPrintableAscii_bounds (checkAll_sound grpcIsPrintableAscii val hacc b hb)

/-- Printable-ASCII validation implies `ConstellationCore.ByteSec` zero-CRLF and zero-NUL safety. -/
theorem m02_printable_implies_byteSec_safe (val : List Nat)
    (h : checkAll grpcIsPrintableAscii val = true) :
    noCrLfInject val = true ∧ noNullBytes val = true := by
  induction val with
  | nil => exact ⟨rfl, rfl⟩
  | cons b rest ih =>
    have hb := grpcIsPrintableAscii_bounds (bool_and_left h)
    have hrest := ih (bool_and_right h)
    refine ⟨?_, ?_⟩
    · show (!isCrLf b && noCrLfInject rest) = true
      unfold isCrLf
      have hncrlf : ¬(b = 13 ∨ b = 10) := fun hc =>
        match hc with
        | Or.inl h13 => hb.2.2.2.2 h13
        | Or.inr h10 => hb.2.2.2.1 h10
      rw [decide_eq_false hncrlf, hrest.1]
      rfl
    · show (!isNullByte b && noNullBytes rest) = true
      unfold isNullByte
      rw [decide_eq_false hb.2.2.1, hrest.2]
      rfl

/-- Batch metadata map validation (`internal/metadata.Validate`) enforces `MetadataHeaderSafe` on every entry. -/
theorem m02_validateMD_sound (pairs : List (List Nat × List Nat))
    (h : grpcValidateMD pairs = true) :
    ∀ kv, kv ∈ pairs → MetadataHeaderSafe kv.1 kv.2 (grpcEndsWithBin kv.1) true := by
  intro kv hmem
  have hpair : grpcValidatePair kv.1 kv.2 = true :=
    checkAll_sound (fun p : List Nat × List Nat => grpcValidatePair p.1 p.2) pairs h kv hmem
  have hs := m02_validatePair_sound kv.1 kv.2
  rw [hpair] at hs
  exact hs

/-- Non-binary metadata value containing CR (`0x0D`) or LF (`0x0A`) or NUL (`0x00`) is rejected. -/
theorem m02_validatePair_rejects_crlf_and_nul :
    grpcValidatePair [120, 45, 116, 101, 115, 116] [111, 107, 13, 10] = false ∧
    grpcValidatePair [120, 45, 116, 101, 115, 116] [111, 107, 0] = false :=
  ⟨rfl, rfl⟩

end GrpcGoCodeCert.Proofs
