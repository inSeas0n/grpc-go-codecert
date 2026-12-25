/-
  GrpcGoCodeCert — Tier-2 Wire Framing & Metadata Validation Models (M01, M02)
  Consumes `ConstellationCore.WireJson`, `ConstellationCore.ByteSec`, and `ConstellationCore.CertComb`.
  Grounded in `grpc/grpc-go v1.86.0`:
    - `rpc_util.go:783-807` (`(*parser).recvMsg` 5-byte BE32 length header + `MaxRecvMsgSize`)
    - `internal/metadata/metadata.go:80-144` (`Validate`, `ValidateKey`, `ValidatePair`, `hasNotPrintable`)
-/
import Vendor.ConstellationCoreSingle
import GrpcGoCodeCert.Spec.SecuritySpec

namespace GrpcGoCodeCert.Spec

open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-! ### M01: `MaxRecvMsgSize` 5-Byte Length-Prefixed Frame Boundary Enforcement -/

/-- Default server `MaxRecvMsgSize` (`server.go:61`, 4 MiB). -/
def GRPC_DEFAULT_MAX_RECV_MSG_SIZE : Nat := 4194304

/-- Build a 5-byte gRPC message header `[compressedFlag (1B)] ++ writeBE32(msgLen)`. -/
def grpcBuildFrameHeader (compressedFlag msgLen : Nat) : List Nat :=
  compressedFlag :: writeBE32 msgLen

/-- Exact model of `(*parser).recvMsg` header validation (`rpc_util.go:789-797`):
    validates 5-byte header length, compression flag in `{0, 1}`, and `BE32(len) <= maxLimit`. -/
def grpcRecvMsgHeaderValid (hdr : List Nat) (maxLimit : Nat) : Bool :=
  match hdr with
  | flag :: rest =>
    decide (hdr.length = 5) &&
    (decide (flag = 0) || decide (flag = 1)) &&
    match readBE32 rest with
    | none => false
    | some len => decide (len ≤ maxLimit)
  | [] => false

/-! ### M02: HTTP/2 Metadata Key & Printable ASCII Value Validation (`internal/metadata/metadata.go`) -/

/-- Allowed non-pseudo metadata key byte: `[0-9a-z_-.]` (`internal/metadata/metadata.go:116`). -/
def grpcIsValidKeyByte (b : Nat) : Bool :=
  (decide (97 ≤ b) && decide (b ≤ 122)) ||
  (decide (48 ≤ b) && decide (b ≤ 57)) ||
  decide (b = 46) ||
  decide (b = 45) ||
  decide (b = 95)

/-- Printable ASCII metadata value byte: `[0x20..0x7E]` (`internal/metadata/metadata.go:93`). -/
def grpcIsPrintableAscii (b : Nat) : Bool :=
  decide (32 ≤ b) && decide (b ≤ 126)

/-- Binary metadata key suffix `"-bin"` (`[45, 98, 105, 110]`). -/
def grpcBinSuffix : List Nat := [45, 98, 105, 110]

/-- Exact check whether a key ends with `"-bin"` (`strings.HasSuffix(key, "-bin")`, `metadata.go:134`). -/
def grpcEndsWithBin (key : List Nat) : Bool :=
  isPrefixOf grpcBinSuffix.reverse key.reverse

/-- Exact model of `internal/metadata.ValidateKey` (`metadata.go:104-121`). -/
def grpcValidateKey (key : List Nat) : Bool :=
  match key with
  | [] => false
  | b :: rest =>
    if decide (b = 58) then
      true
    else
      grpcIsValidKeyByte b && checkAll grpcIsValidKeyByte rest

/-- Exact model of `internal/metadata.ValidatePair` (`metadata.go:130-144`). -/
def grpcValidatePair (key val : List Nat) : Bool :=
  if !grpcValidateKey key then
    false
  else if grpcEndsWithBin key then
    true
  else
    checkAll grpcIsPrintableAscii val

/-- Exact model of `internal/metadata.Validate` over a list of metadata pairs (`metadata.go:80-87`). -/
def grpcValidateMD (pairs : List (List Nat × List Nat)) : Bool :=
  checkAll (fun kv => grpcValidatePair kv.1 kv.2) pairs

end GrpcGoCodeCert.Spec
