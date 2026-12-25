/-
  GrpcGoCodeCert — Deterministic Golden Vector Emitter (112 Balanced Accept + Reject Vectors)
  Consumes `ConstellationCore.WireJson` (`jBool`, `jNat`, `jStr`, `jNatList`, `jField`, `jObj`, `jArr`).
  Supports `--stdout` for deterministic CI diff checks (`diff -u ../artifacts/golden_vectors.json -`).
-/
import GrpcGoCodeCert

open GrpcGoCodeCert.Spec
open ConstellationCore.WireJson

namespace GrpcGoCodeCert.Emit

private def asciiBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.val.toNat)

private def vecRow (id bugId layer : String) (expectedOk : Bool) (params : String) : String :=
  "    " ++ jObj [
    jField "id" (jStr id),
    jField "bug_id" (jStr bugId),
    jField "layer" (jStr layer),
    jField "expected_ok" (jBool expectedOk),
    jField "params" params
  ]

/-! ### H01 (`CVE-2026-33186`): 14 vectors (7 accept, 7 reject) -/
private def h01Vec (id path : String) : String :=
  let bs := asciiBytes path
  let ok := grpcValidMethodPath bs
  vecRow id "H01" "exported" ok (jObj [
    jField "path" (jStr path),
    jField "path_bytes" (jNatList bs)
  ])

private def h01Vectors : List String := [
  h01Vec "H01-01" "/grpc.codecert.Svc/Unary",
  h01Vec "H01-02" "/pkg.Alpha/Beta",
  h01Vec "H01-03" "/a/b",
  h01Vec "H01-04" "/v1.Echo/Ping",
  h01Vec "H01-05" "/org.example.v2.Admin/Reset",
  h01Vec "H01-06" "/foo.bar/baz",
  h01Vec "H01-07" "/s/m",
  h01Vec "H01-08" "grpc.codecert.Svc/Unary",
  h01Vec "H01-09" "pkg.Alpha/Beta",
  h01Vec "H01-10" "a/b",
  h01Vec "H01-11" "",
  h01Vec "H01-12" "noslash",
  h01Vec "H01-13" "/noslash",
  h01Vec "H01-14" "/"
]

/-! ### H02 (`CVE-2026-84303`): 14 vectors (7 accept, 7 reject) -/
private def h02Vec (id rawKey incomingKey policyVal incomingVal : String) : String :=
  let rk := asciiBytes rawKey
  let ik := asciiBytes incomingKey
  let pv := asciiBytes policyVal
  let iv := asciiBytes incomingVal
  let ok := grpcRbacDenyPolicyAllows rk ik pv iv
  vecRow id "H02" "whitebox" ok (jObj [
    jField "policy_key" (jStr rawKey),
    jField "incoming_key" (jStr incomingKey),
    jField "policy_val" (jStr policyVal),
    jField "incoming_val" (jStr incomingVal)
  ])

private def h02Vectors : List String := [
  h02Vec "H02-01" "X-Role" "x-role" "admin" "guest",
  h02Vec "H02-02" "x-role" "x-role" "admin" "user",
  h02Vec "H02-03" "X-Tenant-ID" "x-tenant-id" "blocked" "allowed",
  h02Vec "H02-04" "Host" ":authority" "evil.local" "good.local",
  h02Vec "H02-05" "HOST" ":authority" "banned.svc" "ok.svc",
  h02Vec "H02-06" "Authorization" "authorization" "Bearer bad" "Bearer ok",
  h02Vec "H02-07" "X-Env" "x-other" "prod" "prod",
  h02Vec "H02-08" "X-Role" "x-role" "admin" "admin",
  h02Vec "H02-09" "X-Admin-Key" "x-admin-key" "root" "root",
  h02Vec "H02-10" "Host" ":authority" "evil.local" "evil.local",
  h02Vec "H02-11" ":Scheme" ":scheme" "http" "https",
  h02Vec "H02-12" ":scheme" ":scheme" "http" "https",
  h02Vec "H02-13" "GRPC-Timeout" "grpc-timeout" "1S" "2S",
  h02Vec "H02-14" "grpc-encoding" "grpc-encoding" "gzip" "identity"
]

/-! ### H03 (`CVE-2026-84304`): 14 vectors (7 compact=true, 7 compact=false) -/
private def h03Vec (id : String) (frameCount payloadLen : Nat) : String :=
  let ok := grpcShouldCompactBacklog frameCount (frameCount * payloadLen)
  vecRow id "H03" "whitebox" ok (jObj [
    jField "frame_count" (jNat frameCount),
    jField "payload_len" (jNat payloadLen)
  ])

private def h03Vectors : List String := [
  h03Vec "H03-01" 1025 1,
  h03Vec "H03-02" 1026 1,
  h03Vec "H03-03" 1050 1,
  h03Vec "H03-04" 1100 1,
  h03Vec "H03-05" 1008 2,
  h03Vec "H03-06" 600 42,
  h03Vec "H03-07" 530 55,
  h03Vec "H03-08" 1 1,
  h03Vec "H03-09" 100 1,
  h03Vec "H03-10" 1024 1,
  h03Vec "H03-11" 1006 2,
  h03Vec "H03-12" 1 56,
  h03Vec "H03-13" 10 64,
  h03Vec "H03-14" 200 56
]

/-! ### H04 (`CVE-2026-84445`): 14 vectors (7 accept, 7 reject) -/
private def h04Vec (id : String) (tags : List Nat) : String :=
  let res := grpcCheckAuthorityHeaders tags
  vecRow id "H04" "exported" res.accepted (jObj [
    jField "tags" (jNatList tags),
    jField "eff_auth_count" (jNat res.effAuthCount),
    jField "eff_host_count" (jNat res.effHostCount)
  ])

private def h04Vectors : List String := [
  h04Vec "H04-01" [1],
  h04Vec "H04-02" [0, 1],
  h04Vec "H04-03" [2],
  h04Vec "H04-04" [0, 2],
  h04Vec "H04-05" [1, 2],
  h04Vec "H04-06" [2, 1],
  h04Vec "H04-07" [0, 1, 0, 2],
  h04Vec "H04-08" [],
  h04Vec "H04-09" [0],
  h04Vec "H04-10" [0, 0],
  h04Vec "H04-11" [1, 1],
  h04Vec "H04-12" [0, 1, 1],
  h04Vec "H04-13" [2, 2],
  h04Vec "H04-14" [1, 2, 2]
]

/-! ### H05 (`GHSA-c8wq-grc8-qgrw`): 14 vectors (7 accept, 7 reject with context-cancel verification) -/
private def h05Vec (id : String) (activeStreams maxStreams : Nat) (hasTimeout tapRejects ctxDone : Bool) : String :=
  let ok := grpcTapRpcAdmitted activeStreams maxStreams tapRejects ctxDone
  let cleanNoLeak := grpcTapOutcomeSafe activeStreams maxStreams hasTimeout tapRejects ctxDone true
  vecRow id "H05" "exported" ok (jObj [
    jField "active_streams" (jNat activeStreams),
    jField "max_streams" (jNat maxStreams),
    jField "has_timeout" (jBool hasTimeout),
    jField "tap_rejects" (jBool tapRejects),
    jField "ctx_done" (jBool ctxDone),
    jField "clean_no_leak" (jBool cleanNoLeak)
  ])

private def h05Vectors : List String := [
  h05Vec "H05-01" 0 4 true false false,
  h05Vec "H05-02" 0 4 false false false,
  h05Vec "H05-03" 1 4 true false false,
  h05Vec "H05-04" 0 1 true false false,
  h05Vec "H05-05" 2 5 false false false,
  h05Vec "H05-06" 0 8 true false false,
  h05Vec "H05-07" 1 2 true false false,
  h05Vec "H05-08" 0 4 true true false,
  h05Vec "H05-09" 0 4 false true false,
  h05Vec "H05-10" 0 4 true false true,
  h05Vec "H05-11" 0 4 false false true,
  h05Vec "H05-12" 0 4 true true true,
  h05Vec "H05-13" 1 1 true false false,
  h05Vec "H05-14" 2 2 true true false
]

/-! ### H06 (`CVE-2023-44487`): 14 vectors (7 accept, 7 reject) -/
private def h06QuotaVec (id : String) (activeTr activeH maxConc : Nat) : String :=
  let ok := grpcRapidResetCanSpawn activeTr activeH maxConc
  vecRow id "H06" "exported" ok (jObj [
    jField "kind" (jStr "quota"),
    jField "active_transport" (jNat activeTr),
    jField "active_handlers" (jNat activeH),
    jField "max_concurrent" (jNat maxConc)
  ])

private def h06SidVec (id : String) (ids : List Nat) : String :=
  let ok := grpcStreamIdsValid ids
  vecRow id "H06" "exported" ok (jObj [
    jField "kind" (jStr "stream_ids"),
    jField "stream_ids" (jNatList ids)
  ])

private def h06Vectors : List String := [
  h06QuotaVec "H06-01" 0 0 1,
  h06QuotaVec "H06-02" 0 0 2,
  h06QuotaVec "H06-03" 1 1 2,
  h06QuotaVec "H06-04" 0 1 3,
  h06QuotaVec "H06-05" 2 2 4,
  h06SidVec "H06-06" [1, 3, 5],
  h06SidVec "H06-07" [1, 7, 15],
  h06QuotaVec "H06-08" 0 1 1,
  h06QuotaVec "H06-09" 0 2 2,
  h06QuotaVec "H06-10" 1 2 2,
  h06QuotaVec "H06-11" 1 1 1,
  h06QuotaVec "H06-12" 0 3 3,
  h06SidVec "H06-13" [2, 3],
  h06SidVec "H06-14" [3, 1]
]

/-! ### M01 (`MaxRecvMsgSize`): 14 vectors (7 accept, 7 reject) -/
private def m01Vec (id : String) (flag msgLen maxLimit : Nat) : String :=
  let hdr := grpcBuildFrameHeader flag msgLen
  let ok := grpcRecvMsgHeaderValid hdr maxLimit
  vecRow id "M01" "exported" ok (jObj [
    jField "flag" (jNat flag),
    jField "msg_len" (jNat msgLen),
    jField "max_limit" (jNat maxLimit),
    jField "frame_hdr" (jNatList hdr)
  ])

private def m01Vectors : List String := [
  m01Vec "M01-01" 0 0 1024,
  m01Vec "M01-02" 0 1 1024,
  m01Vec "M01-03" 0 512 1024,
  m01Vec "M01-04" 0 1023 1024,
  m01Vec "M01-05" 0 1024 1024,
  m01Vec "M01-06" 0 64 64,
  m01Vec "M01-07" 0 4096 4096,
  m01Vec "M01-08" 0 1025 1024,
  m01Vec "M01-09" 0 2048 1024,
  m01Vec "M01-10" 0 65 64,
  m01Vec "M01-11" 0 1 0,
  m01Vec "M01-12" 0 4097 4096,
  m01Vec "M01-13" 0 8192 4096,
  m01Vec "M01-14" 0 10000 1024
]

/-! ### M02 (`internal/metadata.ValidatePair`): 14 vectors (7 accept, 7 reject) -/
private def m02Vec (id key : String) (valBytes : List Nat) : String :=
  let kb := asciiBytes key
  let ok := grpcValidatePair kb valBytes
  vecRow id "M02" "whitebox" ok (jObj [
    jField "key" (jStr key),
    jField "key_bytes" (jNatList kb),
    jField "val_bytes" (jNatList valBytes)
  ])

private def m02Vectors : List String := [
  m02Vec "M02-01" "x-trace-id" (asciiBytes "req-42"),
  m02Vec "M02-02" "x-space" [104, 105, 32, 111, 107],
  m02Vec "M02-03" "x-tilde" [118, 97, 108, 126],
  m02Vec "M02-04" "x_under.1-a" (asciiBytes "ok"),
  m02Vec "M02-05" "x-empty-val" [],
  m02Vec "M02-06" "x-data-bin" [0, 13, 10, 255],
  m02Vec "M02-07" ":authority" (asciiBytes "svc.local"),
  m02Vec "M02-08" "x-crlf" [111, 107, 13, 10],
  m02Vec "M02-09" "x-nul" [111, 107, 0],
  m02Vec "M02-10" "x-tab" [97, 9, 98],
  m02Vec "M02-11" "x-ctl" [97, 31, 98],
  m02Vec "M02-12" "x-del" [97, 127, 98],
  m02Vec "M02-13" "X-Upper" (asciiBytes "ok"),
  m02Vec "M02-14" "" (asciiBytes "ok")
]

private def allVectors : List String :=
  h01Vectors ++ h02Vectors ++ h03Vectors ++ h04Vectors ++
  h05Vectors ++ h06Vectors ++ m01Vectors ++ m02Vectors

def renderGoldenJson : String :=
  "{\n" ++
  "  \"schema_version\": \"grpc-go-golden-vectors-v1\",\n" ++
  "  \"project\": \"GrpcGoCodeCert\",\n" ++
  "  \"upstream_repo\": \"https://github.com/grpc/grpc-go\",\n" ++
  "  \"upstream_tag\": \"v1.86.0\",\n" ++
  "  \"upstream_commit\": \"a25e0fe9530f67e361a17bf95fcdbb62c5af1d9a\",\n" ++
  "  \"total_vectors\": " ++ jNat allVectors.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" allVectors ++ "\n" ++
  "  ]\n" ++
  "}\n"

end GrpcGoCodeCert.Emit

def main (args : List String) : IO Unit := do
  let body := GrpcGoCodeCert.Emit.renderGoldenJson
  if args.contains "--stdout" then
    IO.print body
  else
    IO.FS.writeFile "../artifacts/golden_vectors.json" body
    IO.println s!"Wrote ../artifacts/golden_vectors.json ({GrpcGoCodeCert.Emit.allVectors.length} vectors)"
