//go:build grpc_go_whitebox

package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"

	v3rbacpb "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	v3routepb "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	rpb "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/internal/transport"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

type wbGoldenFile struct {
	Vectors []wbGoldenVec `json:"vectors"`
}

type wbGoldenVec struct {
	ID         string         `json:"id"`
	BugID      string         `json:"bug_id"`
	Layer      string         `json:"layer"`
	ExpectedOK bool           `json:"expected_ok"`
	Params     map[string]any `json:"params"`
}

type wbParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
	Detail  string `json:"detail"`
}

type wbFakeSTS struct{ method string }

func (f *wbFakeSTS) Method() string               { return f.method }
func (f *wbFakeSTS) SetHeader(metadata.MD) error  { return nil }
func (f *wbFakeSTS) SendHeader(metadata.MD) error { return nil }
func (f *wbFakeSTS) SetTrailer(metadata.MD) error { return nil }

type wbFakeAddr string

func (a wbFakeAddr) Network() string { return "tcp" }
func (a wbFakeAddr) String() string  { return string(a) }

type wbFakeConn struct{ net.Conn }

func (wbFakeConn) LocalAddr() net.Addr  { return wbFakeAddr("127.0.0.1:50051") }
func (wbFakeConn) RemoteAddr() net.Addr { return wbFakeAddr("127.0.0.1:40000") }

func buildDenyPolicyCfg(policyKey, policyVal string) *rpb.RBAC {
	return &rpb.RBAC{
		Rules: &v3rbacpb.RBAC{
			Action: v3rbacpb.RBAC_DENY,
			Policies: map[string]*v3rbacpb.Policy{
				"deny-header": {
					Permissions: []*v3rbacpb.Permission{{
						Rule: &v3rbacpb.Permission_Header{
							Header: &v3routepb.HeaderMatcher{
								Name: policyKey,
								HeaderMatchSpecifier: &v3routepb.HeaderMatcher_ExactMatch{
									ExactMatch: policyVal,
								},
							},
						},
					}},
					Principals: []*v3rbacpb.Principal{{
						Identifier: &v3rbacpb.Principal_Any{Any: true},
					}},
				},
			},
		},
	}
}

func makeIncomingAuthzCtx(incomingKey, incomingVal string) context.Context {
	ctx := context.Background()
	md := metadata.MD{incomingKey: []string{incomingVal}}
	ctx = metadata.NewIncomingContext(ctx, md)
	ctx = peer.NewContext(ctx, &peer.Peer{Addr: wbFakeAddr("127.0.0.1:40000")})
	ctx = transport.SetConnection(ctx, wbFakeConn{})
	ctx = grpc.NewContextWithServerTransportStream(ctx, &wbFakeSTS{method: "/grpc.codecert.Svc/Call"})
	return ctx
}

// TestWhiteboxH02_Parity runs all 14 H02 vectors live through parseConfig + ChainEngine.IsAuthorized.
func TestWhiteboxH02_Parity(t *testing.T) {
	gp := os.Getenv("GRPC_GO_GOLDEN_JSON")
	if gp == "" {
		t.Fatalf("GRPC_GO_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden json: %v", err)
	}
	var gf wbGoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden json: %v", err)
	}

	var rows []wbParityRow
	for _, vec := range gf.Vectors {
		if vec.BugID != "H02" {
			continue
		}
		pKey, _ := vec.Params["policy_key"].(string)
		iKey, _ := vec.Params["incoming_key"].(string)
		pVal, _ := vec.Params["policy_val"].(string)
		iVal, _ := vec.Params["incoming_val"].(string)

		fc, perr := parseConfig(buildDenyPolicyCfg(pKey, pVal))
		var goAllowed bool
		var detail string
		if perr != nil {
			goAllowed = false
			detail = fmt.Sprintf("parseConfig rejected (%v)", perr)
		} else {
			cfg := fc.(config)
			aerr := cfg.chainEngine.IsAuthorized(makeIncomingAuthzCtx(iKey, iVal))
			goAllowed = (aerr == nil)
			detail = fmt.Sprintf("IsAuthorized err=%v", aerr)
		}
		leanBit := 0
		if vec.ExpectedOK {
			leanBit = 1
		}
		goBit := 0
		if goAllowed {
			goBit = 1
		}
		agreed := leanBit == goBit
		rows = append(rows, wbParityRow{
			ID:      vec.ID,
			BugID:   "H02",
			Layer:   "whitebox",
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
			Detail:  detail,
		})
		if !agreed {
			t.Errorf("H02 PARITY MISMATCH %s: lean=%d go=%d (%s)", vec.ID, leanBit, goBit, detail)
		}
	}
	if len(rows) != 14 {
		t.Fatalf("expected 14 H02 vectors, got %d", len(rows))
	}
	if outPath := os.Getenv("GRPC_GO_WB_PARITY_OUT"); outPath != "" {
		b, _ := json.MarshalIndent(rows, "", "  ")
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write wb parity out: %v", err)
		}
	}
}

// TestWhiteboxH02_MixedCaseHeaderBypass (`CVE-2026-84303`):
// Accumulates all 4 clauses: mixed-case DENY rule `"X-Role"`, mixed-case `"Host"` -> `":authority"`,
// mixed-case forbidden `":Scheme"`, and mixed-case forbidden `"GRPC-Timeout"`.
func TestWhiteboxH02_MixedCaseHeaderBypass(t *testing.T) {
	var violations []string

	// Clause 1: Mixed-case DENY "X-Role" MUST deny incoming lowercase "x-role": "admin".
	if fc, err := parseConfig(buildDenyPolicyCfg("X-Role", "admin")); err != nil {
		violations = append(violations, fmt.Sprintf("X-Role parseConfig error: %v", err))
	} else if aerr := fc.(config).chainEngine.IsAuthorized(makeIncomingAuthzCtx("x-role", "admin")); aerr == nil {
		violations = append(violations, "mixed-case DENY X-Role failed open on incoming x-role=admin")
	}

	// Clause 2: Mixed-case "Host" MUST rewrite to ":authority" and deny ":authority": "evil.local".
	if fc, err := parseConfig(buildDenyPolicyCfg("Host", "evil.local")); err != nil {
		violations = append(violations, fmt.Sprintf("Host parseConfig error: %v", err))
	} else if aerr := fc.(config).chainEngine.IsAuthorized(makeIncomingAuthzCtx(":authority", "evil.local")); aerr == nil {
		violations = append(violations, "mixed-case DENY Host failed open on incoming :authority=evil.local")
	}

	// Clause 3: Mixed-case ":Scheme" MUST be rejected by A41 validation.
	if _, err := parseConfig(buildDenyPolicyCfg(":Scheme", "http")); err == nil {
		violations = append(violations, "mixed-case :Scheme bypassed A41 validation")
	}

	// Clause 4: Mixed-case "GRPC-Timeout" MUST be rejected by A41 validation.
	if _, err := parseConfig(buildDenyPolicyCfg("GRPC-Timeout", "1S")); err == nil {
		violations = append(violations, "mixed-case GRPC-Timeout bypassed A41 validation")
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_H02_XDS_RBAC_MIXED_CASE_HEADER_BYPASS (%d/4 clauses violated): %v",
			len(violations), violations)
	}
}
