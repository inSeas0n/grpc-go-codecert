//go:build grpc_go_whitebox

package server

import (
	"context"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/internal/transport"
	"google.golang.org/grpc/internal/xds/xdsclient/xdsresource"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type wbH04STS struct{ method string }

func (f *wbH04STS) Method() string               { return f.method }
func (f *wbH04STS) SetHeader(metadata.MD) error  { return nil }
func (f *wbH04STS) SendHeader(metadata.MD) error { return nil }
func (f *wbH04STS) SetTrailer(metadata.MD) error { return nil }

type wbH04Stream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *wbH04Stream) Context() context.Context { return s.ctx }

// TestWhiteboxH04_XdsRoutingEmptyAuthorityGuard (`CVE-2026-84445` Hunk 2 — internal/xds/server/routing.go:66):
// Invokes RouteAndProcess directly with an incoming metadata.MD missing `:authority`.
// Clean v1.86.0 returns codes.Internal ("no :authority header present") without panicking;
// reverted routing.go panics with slice index-out-of-range on authority[0].
func TestWhiteboxH04_XdsRoutingEmptyAuthorityGuard(t *testing.T) {
	var urcPtr atomic.Pointer[usableRouteConfiguration]
	urcPtr.Store(&usableRouteConfiguration{
		vhosts: []*xdsresource.VirtualHost{{Domains: []string{"*"}}},
		nodeID: "codecert-node",
	})
	cw := &connWrapper{urc: &urcPtr}

	ctx := context.Background()
	ctx = transport.SetConnection(ctx, cw)
	ctx = grpc.NewContextWithServerTransportStream(ctx, &wbH04STS{method: "/grpc.codecert.Svc/Call"})
	ctx = metadata.NewIncomingContext(ctx, metadata.MD{}) // zero :authority headers

	var panicked bool
	var panicVal any
	var gotErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				panicVal = r
			}
		}()
		_, gotErr = RouteAndProcess(&wbH04Stream{ctx: ctx})
	}()

	if panicked {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: RouteAndProcess panicked on empty :authority: %v", panicVal)
	}
	if gotErr == nil || status.Code(gotErr) != codes.Internal {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: RouteAndProcess err=%v, want codes.Internal", gotErr)
	}
}
