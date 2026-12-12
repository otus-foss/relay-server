package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/app"
	"github.com/otus-foss/relay-server/internal/client"
	"github.com/otus-foss/relay-server/internal/config"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
)

const (
	relayName = "relay.test"
	// staticToken is the static secret of the tests (32 to 512 characters).
	staticToken = "e2e-static-token-0123456789abcdefghijklmnop"
	// upstreamTarget is what clients CONNECT to. The relay's test dial port sends it to the fake
	// image host's random port.
	upstreamTarget = "127.0.0.1:443"
	testTimeout    = 30 * time.Second
)

// Images the fake upstream serves.
var (
	smallImage = pattern(24 << 10)
	largeImage = pattern(512 << 10)
)

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// upstream is a fake HTTPS image host on 127.0.0.1 with a random port.
type upstream struct {
	srv  *httptest.Server
	port uint16
	pool *x509.CertPool
	// conns counts accepted TCP connections.
	conns atomic.Int64
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /small.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(smallImage)
	})
	mux.HandleFunc("GET /large.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(largeImage)
	})
	// /slow sends one byte every 50ms for 10 seconds.
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		for range 200 {
			if _, err := w.Write([]byte{'x'}); err != nil {
				return
			}
			fl.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	})
	u.srv = httptest.NewUnstartedServer(mux)
	u.srv.Config.ErrorLog = discardLog()
	u.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			u.conns.Add(1)
		}
	}
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	u.port = portOf(t, u.srv.Listener.Addr())
	u.pool = x509.NewCertPool()
	u.pool.AddCert(u.srv.Certificate())
	return u
}

// sentinel counts connections to 127.0.0.1 and, where IPv6 works, [::1] on one port. SSRF tests
// point the relay's dial port at it, so any connection that gets through is counted.
type sentinel struct {
	port  uint16
	conns atomic.Int64
}

func newSentinel(t *testing.T) *sentinel {
	t.Helper()
	s := &sentinel{}
	l4, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.port = portOf(t, l4.Addr())
	listeners := []net.Listener{l4}
	if l6, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(int(s.port)))); err == nil {
		listeners = append(listeners, l6)
	}
	var wg sync.WaitGroup
	for _, l := range listeners {
		wg.Go(func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				s.conns.Add(1)
				_ = c.Close()
			}
		})
	}
	t.Cleanup(func() {
		for _, l := range listeners {
			_ = l.Close()
		}
		wg.Wait()
	})
	return s
}

func portOf(t *testing.T, a net.Addr) uint16 {
	t.Helper()
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		t.Fatal(err)
	}
	return ap.Port()
}

// relay is a relay running in the test process.
type relay struct {
	addr        string // host:port of the main listener
	metricsAddr string // host:port of the metrics listener, or empty
	env         map[string]string
	reg         *metrics.Registry
	pool        *x509.CertPool
	stderr      *syncBuffer
	stop        func()
}

// relayCert writes a self-signed certificate for relayName and 127.0.0.1 into dir.
func relayCert(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: relayName},
		DNSNames:     []string{relayName},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "tls.crt")
	keyFile = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

// baseEnv is the environment every test relay starts from: TLS with a self-signed certificate,
// random ports on 127.0.0.1, state in dir, debug logs.
func baseEnv(t *testing.T, dir string) (map[string]string, *x509.CertPool) {
	certFile, keyFile, pool := relayCert(t, dir)
	return map[string]string{
		"RELAY_LISTEN_ADDR":      "127.0.0.1:0",
		"RELAY_PUBLIC_NAME":      relayName,
		"RELAY_TLS_CERT_FILE":    certFile,
		"RELAY_TLS_KEY_FILE":     keyFile,
		"RELAY_KEY_DIR":          filepath.Join(dir, "keys"),
		"RELAY_ACME_CACHE_DIR":   filepath.Join(dir, "acme"),
		"RELAY_POW_BITS":         "4",
		"RELAY_SHUTDOWN_TIMEOUT": "2s",
		"RELAY_LOG":              "debug",
	}, pool
}

// startRelay runs a relay with baseEnv plus env (an empty value removes a variable) and stops
// it when the test ends. dialPort is where tunnels connect instead of 443.
func startRelay(t *testing.T, env map[string]string, dialPort uint16) *relay {
	t.Helper()
	return startRelayWith(t, env, app.Options{DialPort: dialPort})
}

// startRelayWith is startRelay with more options. Ready, Metrics and GenerateKey are set here.
func startRelayWith(t *testing.T, env map[string]string, opts app.Options) *relay {
	t.Helper()
	full, pool := baseEnv(t, t.TempDir())
	for k, v := range env {
		if v == "" {
			delete(full, k)
		} else {
			full[k] = v
		}
	}
	cfg, err := config.Load(func(name string) string { return full[name] })
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	r := &relay{env: full, reg: metrics.NewRegistry(), pool: pool, stderr: &syncBuffer{}}
	ready := make(chan app.Addrs, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	gen := &pptest.Generator{}
	go func() {
		opts.Version = "e2e"
		opts.Ready = func(a app.Addrs) { ready <- a }
		opts.Metrics = r.reg
		opts.GenerateKey = gen.Generate
		done <- app.Run(ctx, cfg, r.stderr, opts)
	}()
	select {
	case a := <-ready:
		r.addr = a.Main.String()
		if a.Metrics != nil {
			r.metricsAddr = a.Metrics.String()
		}
	case err := <-done:
		cancel()
		t.Fatalf("relay did not start: %v\n%s", err, r.stderr)
	case <-time.After(testTimeout):
		cancel()
		t.Fatal("relay did not start in time")
	}
	stopped := false
	r.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("relay stopped with %v", err)
			}
		case <-time.After(testTimeout):
			t.Error("relay did not stop in time")
		}
	}
	t.Cleanup(func() {
		r.stop()
		r.checkLogs(t)
	})
	return r
}

// checkLogs fails the test if the relay's stderr holds a client address, a destination or a
// token.
func (r *relay) checkLogs(t *testing.T) {
	t.Helper()
	logs := r.stderr.String()
	for _, bad := range []string{"127.0.0.1", "::1", "localhost", "10.0.0.1", "169.254", "example.com",
		staticToken, "PrivateToken", "Bearer"} {
		if strings.Contains(logs, bad) {
			t.Errorf("relay logs contain %q:\n%s", bad, logs)
		}
	}
}

func (r *relay) client(t *testing.T, up *upstream) *client.Client {
	t.Helper()
	cfg := client.Config{RelayAddr: r.addr, RelayName: relayName, RootCAs: r.pool}
	if up != nil {
		cfg.TargetTLS = &tls.Config{RootCAs: up.pool, MinVersion: tls.VersionTLS12}
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// counter returns a counter of the relay's registry.
func (r *relay) counter(name, label, value string) uint64 {
	return r.reg.CounterWith(name, "", label, value).Value()
}

func (r *relay) refused(reason string) uint64 {
	return r.counter("relay_requests_refused_total", "reason", reason)
}

func (r *relay) closed(reason string) uint64 {
	return r.counter("relay_tunnels_closed_total", "reason", reason)
}

// waitFor polls cond until it holds or the timeout passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// innerTLS runs the client's own TLS session with the fake image host inside a tunnel.
func innerTLS(ctx context.Context, tunnel net.Conn, up *upstream) (*tls.Conn, error) {
	tc := tls.Client(tunnel, &tls.Config{
		RootCAs:    up.pool,
		ServerName: "127.0.0.1",
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tc, nil
}

// get fetches path from the fake image host through a new tunnel and returns the body.
func get(ctx context.Context, c *client.Client, authorization, path string, up *upstream) ([]byte, error) {
	tunnel, err := c.Tunnel(ctx, authorization, upstreamTarget)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tunnel.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = tunnel.SetDeadline(dl)
	}
	tc, err := innerTLS(ctx, tunnel, up)
	if err != nil {
		return nil, err
	}
	return getOver(ctx, tc, path)
}

func getOver(ctx context.Context, conn net.Conn, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return body, err
	}
	if res.StatusCode != http.StatusOK {
		return body, fmt.Errorf("upstream answered %d", res.StatusCode)
	}
	return body, nil
}

// statusOf returns the relay's status code from a client error, or 0.
func statusOf(err error) int {
	var se *client.StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

// connectResult is the head of the relay's answer to a CONNECT.
type connectResult struct {
	StatusCode int
	Header     http.Header
}

// rawConnect sends one CONNECT for target over TLS and returns the relay's response head.
func (r *relay) rawConnect(t *testing.T, target, authorization string) connectResult {
	t.Helper()
	return r.rawConnectAfter(t, nil, target, authorization)
}

// rawConnectAfter is rawConnect with bytes sent before TLS, such as a PROXY protocol header.
func (r *relay) rawConnectAfter(t *testing.T, before []byte, target, authorization string) connectResult {
	t.Helper()
	raw, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(testTimeout))
	if _, err := raw.Write(before); err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{RootCAs: r.pool, ServerName: relayName, MinVersion: tls.VersionTLS12})
	if err := conn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	var b strings.Builder
	b.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
	if authorization != "" {
		b.WriteString("Proxy-Authorization: " + authorization + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	_ = res.Body.Close()
	return connectResult{StatusCode: res.StatusCode, Header: res.Header}
}

// httpsGet fetches path from the relay's main listener as a plain HTTPS request.
func (r *relay) httpsGet(t *testing.T, path string) (int, string) {
	t.Helper()
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: r.pool, ServerName: relayName, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", r.addr)
			},
			DisableKeepAlives: true,
		},
		Timeout: testTimeout,
	}
	return fetchText(t, hc, "https://"+relayName+path)
}

func fetchText(t *testing.T, hc *http.Client, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

// environ turns env into os.Environ form.
func environ(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

// syncBuffer is a bytes.Buffer safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
