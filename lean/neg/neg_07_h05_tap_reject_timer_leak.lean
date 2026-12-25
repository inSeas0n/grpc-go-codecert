-- Negative Control 07: H05 (`GHSA-c8wq-grc8-qgrw`) reverted `InTapHandle` rejection without `defer cancel` must NOT be leak-free.
import GrpcGoCodeCert
open GrpcGoCodeCert.Spec GrpcGoCodeCert.BugInjection.Historical.H05

theorem neg_07_h05_unregistered_no_cancel_safe :
    grpcTapOutcomeSafe 0 h05MaxStreams h05HasTimeout true false false = true := by
  decide
