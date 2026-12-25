/-
  H06 (`CVE-2023-44487` / `GHSA-m425-mq94-257g`): Witness inputs for HTTP/2 Rapid Reset handler quota bypass.
-/
import GrpcGoCodeCert.Spec.TransportFlowSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H06

/-- Minimal `MaxConcurrentStreams` cap (`1`) where a single `HEADERS` + `RST_STREAM` + `HEADERS`
    burst spawns 2 concurrent handler goroutines when `streamQuota` is reverted. -/
def h06MaxConcurrent : Nat := 1

/-- Valid odd strictly increasing HTTP/2 stream IDs `[1, 3, 5]`. -/
def h06ValidStreamIds : List Nat := [1, 3, 5]

end GrpcGoCodeCert.BugInjection.Historical.H06
