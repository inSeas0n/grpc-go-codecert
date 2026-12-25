/-
  H05 (`GHSA-c8wq-grc8-qgrw`): Witness inputs for `InTapHandle` pre-handler rejection timer leak.
-/
import GrpcGoCodeCert.Spec.TransportFlowSpec

namespace GrpcGoCodeCert.BugInjection.Historical.H05

/-- Configured `MaxStreams` limit for the witness server transport. -/
def h05MaxStreams : Nat := 10

/-- Client request carries an active `grpc-timeout` deadline (`context.WithTimeout`). -/
def h05HasTimeout : Bool := true

end GrpcGoCodeCert.BugInjection.Historical.H05
