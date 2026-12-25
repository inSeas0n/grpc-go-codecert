/-
  H01 (`CVE-2026-33186`): Non-vacuity proofs showing clean `grpcValidMethodPath`
  accepts canonical `"/svc/m"` and rejects `"svc/m"`.
-/
import GrpcGoCodeCert.BugInjection.Historical.H01.Witness
import GrpcGoCodeCert.Proofs.AuthzRoutingProofs

namespace GrpcGoCodeCert.BugInjection.Historical.H01

open GrpcGoCodeCert.Spec
open GrpcGoCodeCert.Proofs

theorem h01_clean_accepts_valid_path :
    grpcValidMethodPath h01ValidPath = true := rfl

theorem h01_clean_rejects_attack_path :
    grpcValidMethodPath h01AttackPath = false := rfl

theorem h01_clean_satisfies_spec_on_attack :
    PathRoutingSafe h01AttackPath (grpcValidMethodPath h01AttackPath) :=
  h01_validMethodPath_sound h01AttackPath

end GrpcGoCodeCert.BugInjection.Historical.H01
