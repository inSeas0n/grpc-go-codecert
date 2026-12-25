-- Negative Control 08: H06 (`CVE-2023-44487`) Rapid Reset must NOT allow spawning a handler at quota (`activeHandlers == maxConcurrent`).
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H06

theorem neg_08_h06_rapid_reset_spawns_over_quota :
    grpcRapidResetCanSpawn 0 h06MaxConcurrent h06MaxConcurrent = true := by
  decide
