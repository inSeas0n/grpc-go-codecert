package harness

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// TestWitnessH01_PathLeadingSlashAuthzBypass (`CVE-2026-33186`):
// Sends malformed `:path` omitting the mandatory leading `/` to a server protected by a
// path-prefix authz interceptor expecting `/grpc.codecert.Secret/`. Clean v1.86.0 rejects
// with codes.Unimplemented before reaching the handler; reverted code routes to the handler.
func TestWitnessH01_PathLeadingSlashAuthzBypass(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS: listen failed: %v", err)
	}
	defer lis.Close()

	var handlerExecuted atomic.Bool
	srv := grpc.NewServer(
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			// Policy denies canonical prefix "/grpc.codecert.Secret/", allows other paths.
			if len(info.FullMethod) >= len("/grpc.codecert.Secret/") &&
				info.FullMethod[:len("/grpc.codecert.Secret/")] == "/grpc.codecert.Secret/" {
				return status.Error(codes.PermissionDenied, "denied by canonical path policy")
			}
			return handler(srv, ss)
		}),
		grpc.UnknownServiceHandler(func(_ any, _ grpc.ServerStream) error {
			handlerExecuted.Store(true)
			return nil
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	c := dialRawH2(t, lis.Addr().String())
	defer c.close()

	// Attack: omit leading '/' ("grpc.codecert.Secret/Admin")
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1,
		BlockFragment: c.encodeHeaders(
			":method", "POST",
			":scheme", "http",
			":path", "grpc.codecert.Secret/Admin",
			":authority", "localhost",
			"content-type", "application/grpc",
			"te", "trailers",
		),
		EndStream:  true,
		EndHeaders: true,
	}); err != nil {
		t.Fatalf("WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS: write headers failed: %v", err)
	}
	_, grpcSt, grpcMsg, _, gotRST, gotGA, err := c.readStreamResponse(1)
	if err != nil {
		t.Fatalf("WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS: read response failed: %v", err)
	}
	if handlerExecuted.Load() || grpcSt != "12" || gotRST || gotGA {
		t.Fatalf("WITNESS_H01_PATH_LEADING_SLASH_AUTHZ_BYPASS: non-leading-slash :path bypassed guard (handlerExecuted=%v grpc-status=%s msg=%q)",
			handlerExecuted.Load(), grpcSt, grpcMsg)
	}
}

// TestWitnessH04_MissingAuthorityHostTransport (`CVE-2026-84445` Hunk 1 — http2_server.go):
// Sends an HTTP/2 request missing BOTH `:authority` and `host`. Clean v1.86.0 early-aborts
// with HTTP 400 / gRPC codes.Internal ("no host or :authority header present") before handler entry.
func TestWitnessH04_MissingAuthorityHostTransport(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: listen failed: %v", err)
	}
	defer lis.Close()

	var handlerEntered atomic.Bool
	var observedAuthLen atomic.Int64
	srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
		handlerEntered.Store(true)
		md, _ := metadata.FromIncomingContext(ss.Context())
		observedAuthLen.Store(int64(len(md.Get(":authority"))))
		return nil
	}))
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	c := dialRawH2(t, lis.Addr().String())
	defer c.close()

	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1,
		BlockFragment: c.encodeHeaders(
			":method", "POST",
			":scheme", "http",
			":path", "/grpc.codecert.Svc/Call",
			"content-type", "application/grpc",
			"te", "trailers",
		),
		EndStream:  true,
		EndHeaders: true,
	}); err != nil {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: write headers failed: %v", err)
	}
	httpSt, grpcSt, grpcMsg, _, _, _, err := c.readStreamResponse(1)
	if err != nil {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: read response failed: %v", err)
	}
	if handlerEntered.Load() || httpSt != "400" || grpcSt != "13" {
		t.Fatalf("WITNESS_H04_MISSING_AUTHORITY_HOST_UNGUARDED: request without :authority/host bypassed early abort (handlerEntered=%v authLen=%d http=%s grpc=%s msg=%q)",
			handlerEntered.Load(), observedAuthLen.Load(), httpSt, grpcSt, grpcMsg)
	}
}

// TestWitnessH05_InTapHandleContextTimerLeak (`GHSA-c8wq-grc8-qgrw`):
// Verifies BOTH rejection clauses (tap returns error AND tap returns already-done context)
// immediately cancel the stream context created with a long client `grpc-timeout`.
func TestWitnessH05_InTapHandleContextTimerLeak(t *testing.T) {
	cases := []struct {
		name      string
		rejectErr bool
		wantCode  codes.Code
	}{
		{name: "tap_error", rejectErr: true, wantCode: codes.PermissionDenied},
		{name: "tap_done_ctx", rejectErr: false, wantCode: codes.DeadlineExceeded},
	}
	var violations []string
	for _, tc := range cases {
		var mu sync.Mutex
		var streamCtx context.Context
		tapFn := func(ctx context.Context, _ *tap.Info) (context.Context, error) {
			mu.Lock()
			streamCtx = ctx
			mu.Unlock()
			if tc.rejectErr {
				return nil, status.Error(codes.PermissionDenied, "rejected by tap")
			}
			doneCtx, cancel := context.WithCancel(ctx)
			cancel()
			return doneCtx, nil
		}

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			violations = append(violations, tc.name+": listen failed")
			continue
		}
		srv := grpc.NewServer(
			grpc.InTapHandle(tapFn),
			grpc.UnknownServiceHandler(func(_ any, _ grpc.ServerStream) error { return nil }),
		)
		go func() { _ = srv.Serve(lis) }()

		cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			srv.Stop()
			_ = lis.Close()
			violations = append(violations, tc.name+": dial failed")
			continue
		}
		// Long 30s client deadline so streamCtx can ONLY close quickly if server calls defer s.cancel().
		rpcCtx, rpcCancel := context.WithTimeout(context.Background(), 30*time.Second)
		req := []byte("x")
		var resp []byte
		callErr := cc.Invoke(rpcCtx, "/grpc.codecert.Tap/Check", &req, &resp, grpc.ForceCodec(rawBytesCodec{}))
		rpcCancel()

		if status.Code(callErr) != tc.wantCode {
			violations = append(violations, tc.name+": unexpected status "+status.Code(callErr).String())
		}
		mu.Lock()
		sctx := streamCtx
		mu.Unlock()
		if sctx == nil {
			violations = append(violations, tc.name+": tap handler never captured streamCtx")
		} else {
			select {
			case <-sctx.Done():
				if !errors.Is(sctx.Err(), context.Canceled) {
					violations = append(violations, tc.name+": wrong ctx err "+sctx.Err().Error())
				}
			case <-time.After(400 * time.Millisecond):
				violations = append(violations, tc.name+": streamCtx timer leaked (not cancelled)")
			}
		}
		_ = cc.Close()
		srv.Stop()
		_ = lis.Close()
	}
	if len(violations) > 0 {
		t.Fatalf("WITNESS_H05_INTAPHANDLE_CONTEXT_TIMER_LEAK (%d/%d clauses violated): %v",
			len(violations), len(cases), violations)
	}
}

// TestWitnessH06_RapidResetHandlerQuotaBypass (`CVE-2023-44487`):
// Sends a burst of HEADERS immediately followed by RST_STREAM(CANCEL) against a server with
// MaxConcurrentStreams(2). Clean v1.86.0 enforces streamQuota so peak concurrent handlers <= 2;
// reverted server spawns > 2 concurrent handler goroutines.
func TestWitnessH06_RapidResetHandlerQuotaBypass(t *testing.T) {
	const limit = 2
	const burst = 10

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS: listen failed: %v", err)
	}
	defer lis.Close()

	var inFlight atomic.Int64
	var peakInFlight atomic.Int64
	releaseCh := make(chan struct{})

	srv := grpc.NewServer(
		grpc.MaxConcurrentStreams(limit),
		grpc.UnknownServiceHandler(func(_ any, _ grpc.ServerStream) error {
			cur := inFlight.Add(1)
			for {
				prev := peakInFlight.Load()
				if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			<-releaseCh
			inFlight.Add(-1)
			return nil
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer func() {
		close(releaseCh)
		srv.Stop()
	}()

	c := dialRawH2(t, lis.Addr().String())
	defer c.close()

	for i := 0; i < burst; i++ {
		sid := uint32(2*i + 1)
		if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: sid,
			BlockFragment: c.encodeHeaders(
				":method", "POST",
				":scheme", "http",
				":path", "/grpc.codecert.RR/Work",
				":authority", "localhost",
				"content-type", "application/grpc",
				"te", "trailers",
			),
			EndStream:  false,
			EndHeaders: true,
		}); err != nil {
			break
		}
		// Immediately cancel the stream on the wire (HTTP/2 Rapid Reset).
		_ = c.fr.WriteRSTStream(sid, http2.ErrCodeCancel)
	}

	time.Sleep(150 * time.Millisecond)
	peak := peakInFlight.Load()
	if peak > limit {
		t.Fatalf("WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS: peak concurrent handlers = %d exceeded MaxConcurrentStreams = %d", peak, limit)
	}
	if peak == 0 {
		t.Fatalf("WITNESS_H06_HTTP2_RAPID_RESET_QUOTA_BYPASS: no handler ran (unexpected transport failure)")
	}
}

// TestWitnessM01_MaxRecvMsgSizeBoundaryBypass (`M01` Mutant — rpc_util.go:795):
// Verifies exact MaxRecvMsgSize boundary cliff: 1024 B accepted, 1025 B rejected with ResourceExhausted.
func TestWitnessM01_MaxRecvMsgSizeBoundaryBypass(t *testing.T) {
	const limit = 1024
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS: listen failed: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(limit),
		grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
			var in []byte
			if err := ss.RecvMsg(&in); err != nil {
				return err
			}
			out := []byte("ok")
			return ss.SendMsg(&out)
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS: dial failed: %v", err)
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Positive control: exact limit (1024 bytes) MUST succeed.
	okBuf := bytes.Repeat([]byte{'B'}, limit)
	var resp []byte
	if err := cc.Invoke(ctx, "/grpc.codecert.Msg/Echo", &okBuf, &resp, grpc.ForceCodec(rawBytesCodec{})); err != nil {
		t.Fatalf("WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS: exact-limit 1024 B payload failed: %v", err)
	}

	// Oversized witness: limit + 1 (1025 bytes) MUST fail with codes.ResourceExhausted.
	overBuf := bytes.Repeat([]byte{'C'}, limit+1)
	err = cc.Invoke(ctx, "/grpc.codecert.Msg/Echo", &overBuf, &resp, grpc.ForceCodec(rawBytesCodec{}))
	if err == nil || status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("WITNESS_M01_MAX_RECV_MSG_SIZE_BYPASS: oversized %d B payload bypassed MaxRecvMsgSize=%d (err=%v)",
			len(overBuf), limit, err)
	}
}
