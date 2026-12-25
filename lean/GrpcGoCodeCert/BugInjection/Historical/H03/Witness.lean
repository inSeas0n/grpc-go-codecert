/-
  H03 (`CVE-2026-84304` / `GHSA-vp52-pcj8-j9qc`): Witness inputs for HTTP/2 DATA fragmentation OOM.
-/
import GrpcGoCodeCert.Spec.TransportFlowSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H03

/-- Single 64-byte payload achieves >= 50% utilization (`(56+64) = 120 <= 2*64 = 128`). -/
def h03LargeFrameLen : Nat := 64

/-- Fragmented 1-byte DATA frame payload triggering high `recvMsg` overhead (`56 B` per `1 B` payload). -/
def h03TinyFrameLen : Nat := 1

/-- Exact trigger count (`BufferPoolingThreshold + 1 = 1025`) where heap `1025 * 57 = 58425 > 58368`. -/
def h03TriggerFrames : Nat := 1025

end GrpcGoCodeCert.BugInjection.Historical.H03
