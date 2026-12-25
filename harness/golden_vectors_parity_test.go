package harness

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

type goldenFile struct {
	TotalVectors int            `json:"total_vectors"`
	Vectors      []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID         string         `json:"id"`
	BugID      string         `json:"bug_id"`
	Layer      string         `json:"layer"`
	ExpectedOK bool           `json:"expected_ok"`
	Params     map[string]any `json:"params"`
}

type parityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
	Detail  string `json:"detail"`
}

type parityReport1A struct {
	Layer   string      `json:"layer"`
	Checked int         `json:"checked"`
	Rows    []parityRow `json:"rows"`
}

// rawBytesCodec sends exact raw []byte payloads with zero protobuf framing overhead
// so M01 tests exercise exact MaxRecvMsgSize byte boundaries live in (*parser).recvMsg.
type rawBytesCodec struct{}

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	return *b, nil
}

func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawBytesCodec: unexpected type %T", v)
	}
	*b = append((*b)[:0], data...)
	return nil
}

func (rawBytesCodec) Name() string { return "rawbytes" }

func init() {
	encoding.RegisterCodec(rawBytesCodec{})
}

type rawH2Client struct {
	conn net.Conn
	fr   *http2.Framer
	hbuf bytes.Buffer
	henc *hpack.Encoder
}

func dialRawH2(t *testing.T, addr string) *rawH2Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	c := &rawH2Client{conn: conn}
	c.henc = hpack.NewEncoder(&c.hbuf)
	c.fr = http2.NewFramer(conn, conn)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		_ = conn.Close()
		t.Fatalf("write preface: %v", err)
	}
	if err := c.fr.WriteSettings(); err != nil {
		_ = conn.Close()
		t.Fatalf("write settings: %v", err)
	}
	// Read server initial SETTINGS and ACK it.
	for i := 0; i < 8; i++ {
		f, err := c.fr.ReadFrame()
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read initial server frame: %v", err)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if err := c.fr.WriteSettingsAck(); err != nil {
				_ = conn.Close()
				t.Fatalf("write settings ack: %v", err)
			}
			break
		}
	}
	return c
}

func (c *rawH2Client) close() {
	_ = c.conn.Close()
}

func (c *rawH2Client) encodeHeaders(kv ...string) []byte {
	c.hbuf.Reset()
	for i := 0; i+1 < len(kv); i += 2 {
		_ = c.henc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	out := make([]byte, c.hbuf.Len())
	copy(out, c.hbuf.Bytes())
	return out
}

func (c *rawH2Client) readStreamResponse(streamID uint32) (httpStatus, grpcStatus, grpcMsg string, rstCode http2.ErrCode, gotRST, gotGoAway bool, err error) {
	for {
		f, rerr := c.fr.ReadFrame()
		if rerr != nil {
			return "", "", "", 0, false, false, rerr
		}
		switch fr := f.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = c.fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			if fr.StreamID != streamID {
				continue
			}
			for _, hf := range fr.Fields {
				switch hf.Name {
				case ":status":
					httpStatus = hf.Value
				case "grpc-status":
					grpcStatus = hf.Value
				case "grpc-message":
					grpcMsg = hf.Value
				}
			}
			if fr.StreamEnded() || grpcStatus != "" {
				return httpStatus, grpcStatus, grpcMsg, 0, false, false, nil
			}
		case *http2.RSTStreamFrame:
			if fr.StreamID == streamID {
				return httpStatus, grpcStatus, grpcMsg, fr.ErrCode, true, false, nil
			}
		case *http2.GoAwayFrame:
			return httpStatus, grpcStatus, grpcMsg, fr.ErrCode, false, true, nil
		}
	}
}

func loadGoldenVectors(t *testing.T) goldenFile {
	t.Helper()
	path := os.Getenv("GRPC_GO_GOLDEN_JSON")
	if path == "" {
		path = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", path, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	return gf
}

func boolToBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func asInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	default:
		return 0
	}
}

func asIntSlice(v any) []int {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(arr))
	for _, it := range arr {
		out = append(out, asInt(it))
	}
	return out
}

func newEphemeralServerTLS(t *testing.T) (srvTLS *tls.Config, cliTLS *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool.AddCert(parsed)

	srvTLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS13,
	}
	cliTLS = &tls.Config{
		RootCAs:    pool,
		ServerName: "127.0.0.1",
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS13,
	}
	return srvTLS, cliTLS
}

// TestLayer1A_ALPN_H2_PositiveControl enforces real ALPN "h2" TLS negotiation + HTTP/2 SETTINGS
// frame exchange and live Unary RPC against grpc.NewServer (0 CGO, ephemeral stdlib ECDSA PKI).
func TestLayer1A_ALPN_H2_PositiveControl(t *testing.T) {
	srvTLS, cliTLS := newEphemeralServerTLS(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(srvTLS)),
		grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
			var in []byte
			if err := ss.RecvMsg(&in); err != nil {
				return err
			}
			out := []byte("pong")
			return ss.SendMsg(&out)
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	// 1. Raw TLS ALPN h2 + HTTP/2 preface + empty SETTINGS positive control (>= 9-byte server frame).
	tlsConn, err := tls.Dial("tcp", lis.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("tls.Dial ALPN h2 failed: %v", err)
	}
	defer tlsConn.Close()
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated ALPN = %q, want \"h2\"", got)
	}
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	emptySettings := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := tlsConn.Write(append([]byte(http2.ClientPreface), emptySettings...)); err != nil {
		t.Fatalf("write h2 preface+settings: %v", err)
	}
	frameHdr := make([]byte, 9)
	if _, err := io.ReadFull(tlsConn, frameHdr); err != nil {
		t.Fatalf("read server HTTP/2 SETTINGS frame (>=9B): %v", err)
	}

	// 2. End-to-end Unary RPC over ALPN h2 TLS.
	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient TLS: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req := []byte("ping")
	var resp []byte
	if err := cc.Invoke(ctx, "/grpc.codecert.Health/Ping", &req, &resp, grpc.ForceCodec(rawBytesCodec{})); err != nil {
		t.Fatalf("TLS ALPN h2 Invoke failed: %v", err)
	}
}

func runH01Vector(t *testing.T, addr string, vec goldenVector) (bool, string) {
	t.Helper()
	pathStr, _ := vec.Params["path"].(string)
	c := dialRawH2(t, addr)
	defer c.close()

	hdrBlock := c.encodeHeaders(
		":method", "POST",
		":scheme", "http",
		":path", pathStr,
		":authority", "localhost",
		"content-type", "application/grpc",
		"te", "trailers",
	)
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hdrBlock,
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		return false, fmt.Sprintf("write headers err=%v", err)
	}
	httpSt, grpcSt, grpcMsg, rstCode, gotRST, gotGA, err := c.readStreamResponse(1)
	if err != nil {
		return false, fmt.Sprintf("read err=%v", err)
	}
	ok := !gotRST && !gotGA && grpcSt == "0"
	return ok, fmt.Sprintf("path=%q http=%s grpc=%s msg=%q rst=%v(%v) ga=%v", pathStr, httpSt, grpcSt, grpcMsg, gotRST, rstCode, gotGA)
}

func runH04Vector(t *testing.T, addr string, lastAuthCount *atomic.Int64, lastHostCount *atomic.Int64, vec goldenVector) (bool, string) {
	t.Helper()
	tags := asIntSlice(vec.Params["tags"])
	lastAuthCount.Store(-1)
	lastHostCount.Store(-1)

	c := dialRawH2(t, addr)
	defer c.close()

	// RFC 7540 §8.1.2.1: all pseudo-headers (:method, :scheme, :path, :authority)
	// MUST precede regular headers (content-type, te, host, x-extra-*).
	pseudoKV := []string{
		":method", "POST",
		":scheme", "http",
		":path", "/grpc.codecert.Auth/Check",
	}
	regKV := []string{
		"content-type", "application/grpc",
		"te", "trailers",
	}
	extraIdx := 0
	for _, tag := range tags {
		switch tag {
		case 1:
			pseudoKV = append(pseudoKV, ":authority", "svc.local")
		case 2:
			regKV = append(regKV, "host", "host.local")
		default:
			extraIdx++
			regKV = append(regKV, fmt.Sprintf("x-extra-%d", extraIdx), "v")
		}
	}
	kv := append(pseudoKV, regKV...)
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: c.encodeHeaders(kv...),
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		return false, fmt.Sprintf("write headers err=%v", err)
	}
	httpSt, grpcSt, grpcMsg, _, gotRST, gotGA, err := c.readStreamResponse(1)
	if err != nil {
		return false, fmt.Sprintf("read err=%v", err)
	}
	accepted := !gotRST && !gotGA && grpcSt == "0"
	// On accepted RPCs, also enforce exact A41 normalized effAuthCount==1, effHostCount==0.
	if accepted {
		if lastAuthCount.Load() != 1 || lastHostCount.Load() != 0 {
			return false, fmt.Sprintf("A41 post-norm mismatch auth=%d host=%d", lastAuthCount.Load(), lastHostCount.Load())
		}
	}
	return accepted, fmt.Sprintf("tags=%v http=%s grpc=%s msg=%q auth=%d host=%d", tags, httpSt, grpcSt, grpcMsg, lastAuthCount.Load(), lastHostCount.Load())
}

func runH05Vector(t *testing.T, vec goldenVector) (bool, string) {
	t.Helper()
	activeStreams := asInt(vec.Params["active_streams"])
	maxStreams := asInt(vec.Params["max_streams"])
	hasTimeout, _ := vec.Params["has_timeout"].(bool)
	tapRejects, _ := vec.Params["tap_rejects"].(bool)
	ctxDone, _ := vec.Params["ctx_done"].(bool)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	holdCh := make(chan struct{})
	var holdEntered sync.WaitGroup
	holdEntered.Add(activeStreams)
	var probeHit atomic.Bool
	var mu sync.Mutex
	var capturedProbeCtx context.Context

	tapFn := func(ctx context.Context, info *tap.Info) (context.Context, error) {
		if info.FullMethodName == "/grpc.codecert.Tap/Hold" {
			return ctx, nil
		}
		mu.Lock()
		capturedProbeCtx = ctx
		mu.Unlock()
		if tapRejects {
			return nil, status.Error(codes.PermissionDenied, "tap denied")
		}
		if ctxDone {
			c2, cancel := context.WithCancel(ctx)
			cancel()
			return c2, nil
		}
		return ctx, nil
	}

	srv := grpc.NewServer(
		grpc.MaxConcurrentStreams(uint32(maxStreams)),
		grpc.InTapHandle(tapFn),
		grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
			m, _ := grpc.MethodFromServerStream(ss)
			if m == "/grpc.codecert.Tap/Hold" {
				holdEntered.Done()
				<-holdCh
				return nil
			}
			probeHit.Store(true)
			return nil
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer func() {
		close(holdCh)
		srv.Stop()
	}()

	c := dialRawH2(t, lis.Addr().String())
	defer c.close()

	nextSID := uint32(1)
	for i := 0; i < activeStreams; i++ {
		if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: nextSID,
			BlockFragment: c.encodeHeaders(
				":method", "POST",
				":scheme", "http",
				":path", "/grpc.codecert.Tap/Hold",
				":authority", "localhost",
				"content-type", "application/grpc",
				"te", "trailers",
			),
			EndStream:  false,
			EndHeaders: true,
		}); err != nil {
			return false, fmt.Sprintf("hold write err=%v", err)
		}
		nextSID += 2
	}
	if activeStreams > 0 {
		doneWait := make(chan struct{})
		go func() { holdEntered.Wait(); close(doneWait) }()
		select {
		case <-doneWait:
		case <-time.After(2 * time.Second):
			return false, "timeout waiting for hold streams"
		}
	}

	probeKV := []string{
		":method", "POST",
		":scheme", "http",
		":path", "/grpc.codecert.Tap/Probe",
		":authority", "localhost",
		"content-type", "application/grpc",
		"te", "trailers",
	}
	if hasTimeout {
		probeKV = append(probeKV, "grpc-timeout", "30S")
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      nextSID,
		BlockFragment: c.encodeHeaders(probeKV...),
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		return false, fmt.Sprintf("probe write err=%v", err)
	}

	_, grpcSt, _, rstCode, gotRST, _, err := c.readStreamResponse(nextSID)
	if err != nil {
		return false, fmt.Sprintf("probe read err=%v", err)
	}
	admitted := !gotRST && grpcSt == "0" && probeHit.Load()

	// Anti-mirage GHSA-c8wq-grc8-qgrw check: if InTapHandle rejected or returned done ctx
	// on a timed request, streamCtx MUST be cancelled immediately (never leaked!).
	if !admitted && (tapRejects || ctxDone) && hasTimeout {
		mu.Lock()
		pctx := capturedProbeCtx
		mu.Unlock()
		if pctx != nil {
			select {
			case <-pctx.Done():
				if !errors.Is(pctx.Err(), context.Canceled) {
					return !vec.ExpectedOK, fmt.Sprintf("leaked/wrong ctx err=%v", pctx.Err())
				}
			case <-time.After(400 * time.Millisecond):
				return !vec.ExpectedOK, "streamCtx leaked (not cancelled on InTapHandle reject)"
			}
		}
	}
	return admitted, fmt.Sprintf("active=%d max=%d to=%v rej=%v done=%v grpc=%s rst=%v(%v) hit=%v",
		activeStreams, maxStreams, hasTimeout, tapRejects, ctxDone, grpcSt, gotRST, rstCode, probeHit.Load())
}

func runH06Vector(t *testing.T, vec goldenVector) (bool, string) {
	t.Helper()
	kind, _ := vec.Params["kind"].(string)
	if kind == "stream_ids" {
		ids := asIntSlice(vec.Params["stream_ids"])
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer lis.Close()
		srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, _ grpc.ServerStream) error {
			return nil
		}))
		go func() { _ = srv.Serve(lis) }()
		defer srv.Stop()

		c := dialRawH2(t, lis.Addr().String())
		defer c.close()
		for _, sid := range ids {
			if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID: uint32(sid),
				BlockFragment: c.encodeHeaders(
					":method", "POST",
					":scheme", "http",
					":path", "/grpc.codecert.RR/Ping",
					":authority", "localhost",
					"content-type", "application/grpc",
					"te", "trailers",
				),
				EndStream:  true,
				EndHeaders: true,
			}); err != nil {
				return false, fmt.Sprintf("write sid=%d err=%v", sid, err)
			}
			_, grpcSt, _, _, gotRST, gotGA, err := c.readStreamResponse(uint32(sid))
			if err != nil || gotRST || gotGA || grpcSt != "0" {
				return false, fmt.Sprintf("sid=%d rejected grpc=%s rst=%v ga=%v err=%v", sid, grpcSt, gotRST, gotGA, err)
			}
		}
		return true, fmt.Sprintf("stream_ids=%v all ok", ids)
	}

	activeTr := asInt(vec.Params["active_transport"])
	activeH := asInt(vec.Params["active_handlers"])
	maxConc := asInt(vec.Params["max_concurrent"])

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	holdCh := make(chan struct{})
	var holdEntered sync.WaitGroup
	holdEntered.Add(activeH)
	probeStarted := make(chan struct{}, 1)

	srv := grpc.NewServer(
		grpc.MaxConcurrentStreams(uint32(maxConc)),
		grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
			m, _ := grpc.MethodFromServerStream(ss)
			if m == "/grpc.codecert.RR/Hold" {
				holdEntered.Done()
				<-holdCh
				return nil
			}
			select {
			case probeStarted <- struct{}{}:
			default:
			}
			return nil
		}),
	)
	go func() { _ = srv.Serve(lis) }()
	defer func() {
		close(holdCh)
		srv.Stop()
	}()

	c := dialRawH2(t, lis.Addr().String())
	defer c.close()

	nextSID := uint32(1)
	holdSIDs := make([]uint32, 0, activeH)
	for i := 0; i < activeH; i++ {
		if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: nextSID,
			BlockFragment: c.encodeHeaders(
				":method", "POST",
				":scheme", "http",
				":path", "/grpc.codecert.RR/Hold",
				":authority", "localhost",
				"content-type", "application/grpc",
				"te", "trailers",
			),
			EndStream:  false,
			EndHeaders: true,
		}); err != nil {
			return false, fmt.Sprintf("hold write err=%v", err)
		}
		holdSIDs = append(holdSIDs, nextSID)
		nextSID += 2
	}
	if activeH > 0 {
		doneWait := make(chan struct{})
		go func() { holdEntered.Wait(); close(doneWait) }()
		select {
		case <-doneWait:
		case <-time.After(2 * time.Second):
			return false, "timeout waiting for hold handlers"
		}
	}

	// Send RST_STREAM on (activeH - activeTr) streams so transport activeStreams drops
	// to activeTr while activeH handler goroutines remain in-flight (Rapid Reset state).
	toReset := activeH - activeTr
	for i := 0; i < toReset && i < len(holdSIDs); i++ {
		_ = c.fr.WriteRSTStream(holdSIDs[i], http2.ErrCodeCancel)
	}
	if toReset > 0 {
		time.Sleep(25 * time.Millisecond)
	}

	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: nextSID,
		BlockFragment: c.encodeHeaders(
			":method", "POST",
			":scheme", "http",
			":path", "/grpc.codecert.RR/Probe",
			":authority", "localhost",
			"content-type", "application/grpc",
			"te", "trailers",
		),
		EndStream:  true,
		EndHeaders: true,
	}); err != nil {
		return false, fmt.Sprintf("probe write err=%v", err)
	}

	select {
	case <-probeStarted:
		return true, fmt.Sprintf("tr=%d h=%d max=%d -> spawned", activeTr, activeH, maxConc)
	case <-time.After(100 * time.Millisecond):
		return false, fmt.Sprintf("tr=%d h=%d max=%d -> blocked/refused", activeTr, activeH, maxConc)
	}
}

func runM01Vector(t *testing.T, vec goldenVector) (bool, string) {
	t.Helper()
	msgLen := asInt(vec.Params["msg_len"])
	maxLimit := asInt(vec.Params["max_limit"])

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(maxLimit),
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
		t.Fatalf("NewClient: %v", err)
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	payload := bytes.Repeat([]byte{'A'}, msgLen)
	var resp []byte
	err = cc.Invoke(ctx, "/grpc.codecert.Msg/Echo", &payload, &resp, grpc.ForceCodec(rawBytesCodec{}))
	if err == nil {
		return true, fmt.Sprintf("len=%d limit=%d -> OK", msgLen, maxLimit)
	}
	return false, fmt.Sprintf("len=%d limit=%d -> code=%v", msgLen, maxLimit, status.Code(err))
}

// TestLayer1A_GoldenVectorsParity drives live exported google.golang.org/grpc APIs on 100%
// of Layer-1A vectors (70 vectors across H01, H04, H05, H06, M01) with zero inline stubs.
func TestLayer1A_GoldenVectorsParity(t *testing.T) {
	gf := loadGoldenVectors(t)

	// Shared H01 server
	h01Lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("h01 listen: %v", err)
	}
	defer h01Lis.Close()
	h01Srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, _ grpc.ServerStream) error {
		return nil
	}))
	go func() { _ = h01Srv.Serve(h01Lis) }()
	defer h01Srv.Stop()

	// Shared H04 server recording incoming normalized :authority & host counts
	var h04AuthCnt, h04HostCnt atomic.Int64
	h04Lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("h04 listen: %v", err)
	}
	defer h04Lis.Close()
	h04Srv := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, ss grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(ss.Context())
		h04AuthCnt.Store(int64(len(md.Get(":authority"))))
		h04HostCnt.Store(int64(len(md.Get("host"))))
		return nil
	}))
	go func() { _ = h04Srv.Serve(h04Lis) }()
	defer h04Srv.Stop()

	rows := make([]parityRow, 0, 70)
	for _, vec := range gf.Vectors {
		if vec.Layer != "exported" {
			continue
		}
		var goOK bool
		var detail string
		switch vec.BugID {
		case "H01":
			goOK, detail = runH01Vector(t, h01Lis.Addr().String(), vec)
		case "H04":
			goOK, detail = runH04Vector(t, h04Lis.Addr().String(), &h04AuthCnt, &h04HostCnt, vec)
		case "H05":
			goOK, detail = runH05Vector(t, vec)
		case "H06":
			goOK, detail = runH06Vector(t, vec)
		case "M01":
			goOK, detail = runM01Vector(t, vec)
		default:
			t.Fatalf("unexpected exported vector bug_id=%s id=%s", vec.BugID, vec.ID)
		}
		leanBit := boolToBit(vec.ExpectedOK)
		goBit := boolToBit(goOK)
		agreed := leanBit == goBit
		rows = append(rows, parityRow{
			ID:      vec.ID,
			BugID:   vec.BugID,
			Layer:   "exported",
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
			Detail:  detail,
		})
		if !agreed {
			t.Errorf("PARITY MISMATCH %s (%s): lean=%d go=%d (%s)", vec.ID, vec.BugID, leanBit, goBit, detail)
		}
	}

	if len(rows) != 70 {
		t.Fatalf("expected 70 Layer-1A exported vectors, checked %d", len(rows))
	}

	if outPath := os.Getenv("GRPC_GO_PARITY_REPORT_1A"); outPath != "" {
		rep := parityReport1A{Layer: "1A_exported", Checked: len(rows), Rows: rows}
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write parity 1A report: %v", err)
		}
	}
}
