package proxy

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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/netguard"
)

// TestMain fails the package if any goroutine running code from this package (server
// connections, tunnel copies, timers, fake upstreams) is still alive after the tests. It looks at
// stacks rather than counts so goroutines of the testing and fuzzing machinery do not matter.
func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		var leaked []string
		deadline := time.Now().Add(5 * time.Second)
		for {
			leaked = leakedGoroutines()
			if len(leaked) == 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if len(leaked) > 0 {
			fmt.Fprintf(os.Stderr, "%d leaked goroutines:\n\n%s\n", len(leaked), strings.Join(leaked, "\n\n"))
			code = 1
		}
	}
	os.Exit(code)
}

func leakedGoroutines() []string {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var out []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "relay-server/internal/proxy.") && !strings.Contains(g, "proxy.TestMain") &&
			!strings.Contains(g, "proxy.leakedGoroutines") {
			out = append(out, g)
		}
	}
	return out
}

var (
	testCertOnce sync.Once
	testCert     tls.Certificate
	testPool     *x509.CertPool
)

func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	testCertOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "relay.test"},
			DNSNames:     []string{"relay.test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		testCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
		testPool = x509.NewCertPool()
		testPool.AddCert(leaf)
	})
	return testCert, testPool
}

// upstream is a fake image host. By default it echoes. In lateEcho mode it reads until EOF,
// waits, then sends everything back, which only works if the relay keeps the way back open
// after the client half-closes.
type upstream struct {
	ln       net.Listener
	port     uint16
	accepted atomic.Int32
	received atomic.Int64
	lateEcho atomic.Bool
	wg       sync.WaitGroup
}

func newUpstream(t *testing.T, lateEcho bool) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{ln: ln, port: uint16(ln.Addr().(*net.TCPAddr).Port)}
	u.lateEcho.Store(lateEcho)
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.accepted.Add(1)
			u.wg.Add(1)
			go func() {
				defer u.wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if u.lateEcho.Load() {
					b, _ := io.ReadAll(c)
					u.received.Add(int64(len(b)))
					time.Sleep(50 * time.Millisecond)
					_, _ = c.Write(b)
				} else {
					n, _ := io.Copy(c, countingReader{c, &u.received})
					_ = n
				}
				_ = c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		u.wg.Wait()
	})
	return u
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// countingResolver records lookups.
type countingResolver struct {
	calls atomic.Int32
	addrs map[string][]netip.Addr
}

func (r *countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	if a, ok := r.addrs[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// countingDialer wraps a Dialer and counts dials.
type countingDialer struct {
	Dialer
	calls atomic.Int32
}

func (d *countingDialer) Dial(ctx context.Context, host string) (net.Conn, error) {
	d.calls.Add(1)
	return d.Dialer.Dial(ctx, host)
}

type dialFunc func(ctx context.Context, host string) (net.Conn, error)

func (f dialFunc) Dial(ctx context.Context, host string) (net.Conn, error) { return f(ctx, host) }

type authFunc func(ctx context.Context, value string) error

func (f authFunc) Authenticate(ctx context.Context, v string) error { return f(ctx, v) }
func (authFunc) Challenges() []string                               { return []string{"Bearer"} }

const secret = "s3cret"

type env struct {
	t        *testing.T
	srv      *Server
	cfg      Config
	addr     string
	tls      bool
	up       *upstream
	resolver *countingResolver
	dialer   *countingDialer
	reg      *metrics.Registry
	served   chan error
}

type option func(*env)

func plain(e *env) { e.tls = false }

func withConfig(f func(*Config)) option { return func(e *env) { f(&e.cfg) } }

func lateEcho(e *env) { e.up.lateEcho.Store(true) }

func newEnv(t *testing.T, opts ...option) *env {
	t.Helper()
	cert, _ := certificate(t)
	e := &env{t: t, tls: true, up: newUpstream(t, false), reg: metrics.NewRegistry(), served: make(chan error, 1)}
	e.resolver = &countingResolver{addrs: map[string][]netip.Addr{
		"img.test.":     {netip.MustParseAddr("127.0.0.1")},
		"private.test.": {netip.MustParseAddr("10.0.0.1")},
	}}
	e.dialer = &countingDialer{Dialer: &netguard.Dialer{
		Policy:   &netguard.Policy{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
		Resolver: e.resolver,
		Port:     e.up.port,
		Timeout:  2 * time.Second,
	}}
	static, err := auth.NewStatic([]string{secret})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = Config{
		Auth:    static,
		Dialer:  e.dialer,
		Metrics: e.reg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/healthz":
				_, _ = io.WriteString(w, "ok")
			case "/echo":
				b, _ := io.ReadAll(r.Body)
				w.Header().Set("X-Remote", r.RemoteAddr)
				w.Header().Set("X-TLS", fmt.Sprint(r.TLS != nil))
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(b)
			case "/panic":
				panic("handler exploded with secret data")
			case "/big":
				_, _ = w.Write(make([]byte, 600))
				_, _ = w.Write(make([]byte, 600))
			case "/nocontent":
				w.WriteHeader(http.StatusNoContent)
				_, _ = w.Write([]byte("dropped"))
			default:
				http.NotFound(w, r)
			}
		}),
		MaxResponseBytes: 1000,
	}
	for _, o := range opts {
		o(e)
	}
	srv, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	if e.tls {
		ln = tls.NewListener(ln, TLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, ACMEProtocol))
	}
	go func() { e.served <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-e.served; !errors.Is(err, ErrServerClosed) {
			t.Errorf("Serve returned %v", err)
		}
	})
	return e
}

func (e *env) dial(protos ...string) net.Conn {
	e.t.Helper()
	c, err := e.dialErr(protos...)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// dialErr is dial without failing the test, so other goroutines can use it.
func (e *env) dialErr(protos ...string) (net.Conn, error) {
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		return nil, err
	}
	if !e.tls {
		e.t.Cleanup(func() { _ = c.Close() })
		return c, nil
	}
	_, pool := certificate(e.t)
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	tc := tls.Client(c, &tls.Config{ServerName: "relay.test", RootCAs: pool, NextProtos: protos, MinVersion: tls.VersionTLS12})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = tc.SetDeadline(time.Time{})
	e.t.Cleanup(func() { _ = tc.Close() })
	return tc, nil
}

// tryDo is do without failing the test, so other goroutines can use it.
func (e *env) tryDo(raw string) (string, error) {
	c, err := e.dialErr()
	if err != nil {
		return "", err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		return "", err
	}
	return readResponseHead(e.t, bufio.NewReader(c)), nil
}

// blockingDialer holds every dial until release is closed (or the server shuts down), then fails
// it.
type blockingDialer struct {
	entered chan struct{}
	release chan struct{}
}

func newBlockingDialer() *blockingDialer {
	return &blockingDialer{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (d *blockingDialer) Dial(ctx context.Context, _ string) (net.Conn, error) {
	d.entered <- struct{}{}
	select {
	case <-d.release:
	case <-ctx.Done():
	}
	return nil, netguard.ErrUnreachable
}

// startBlocked sends an authenticated CONNECT from another goroutine and returns once its dial,
// held by d, has started. The returned function releases the dial and returns the response head.
// The test's cleanup does the same, so the goroutine never outlives the test.
func (e *env) startBlocked(d *blockingDialer) func() string {
	e.t.Helper()
	done := make(chan struct{})
	var head string
	go func() {
		defer close(done)
		h, err := e.tryDo(authed("img.test:443"))
		if err != nil {
			e.t.Error(err)
		}
		head = h
	}()
	finish := sync.OnceValue(func() string {
		close(d.release)
		<-done
		return head
	})
	e.t.Cleanup(func() { finish() })
	select {
	case <-d.entered:
	case <-done:
		e.t.Fatalf("request ended before its dial: %q", head)
	case <-time.After(5 * time.Second):
		e.t.Fatal("dial never started")
	}
	return finish
}

// do sends raw and returns the response head and a reader for what follows.
func (e *env) do(raw string) (string, net.Conn, *bufio.Reader) {
	e.t.Helper()
	c := e.dial()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		e.t.Fatal(err)
	}
	br := bufio.NewReader(c)
	return readResponseHead(e.t, br), c, br
}

func readResponseHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		head.WriteString(line)
		if err != nil {
			return head.String()
		}
		if line == "\r\n" {
			return head.String()
		}
	}
}

func connectReq(target, extra string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + extra + "\r\n"
}

func authed(target string) string {
	return connectReq(target, "Proxy-Authorization: Bearer "+secret+"\r\n")
}

func (e *env) count(name, label, value string) uint64 {
	if label == "" {
		return e.reg.Counter(name, "").Value()
	}
	return e.reg.CounterWith(name, "", label, value).Value()
}

func (e *env) refusedCount(reason string) uint64 {
	return e.count("relay_requests_refused_total", "reason", reason)
}

func (e *env) closedCount(reason string) uint64 {
	return e.count("relay_tunnels_closed_total", "reason", reason)
}

// eventually polls cond for up to two seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// expectClosed reads until EOF or error and fails if that takes longer than within.
func expectClosed(t *testing.T, r io.Reader, c net.Conn, within time.Duration) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	b, err := io.ReadAll(r)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection still open after %v", within)
	}
	return b
}

func TestTunnelEcho(t *testing.T) {
	for _, mode := range []struct {
		name string
		opts []option
	}{{"tls", nil}, {"plain", []option{plain}}} {
		t.Run(mode.name, func(t *testing.T) {
			e := newEnv(t, mode.opts...)
			head, c, br := e.do(authed("img.test:443"))
			if head != "HTTP/1.1 200 Connection established\r\n\r\n" {
				t.Fatalf("got %q", head)
			}
			msg := "\x16\x03" + strings.Repeat("hello ", 1000)
			if _, err := io.WriteString(c, msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
				t.Fatalf("echo: %v", err)
			}
			if err := closeWrite(c); err != nil {
				t.Fatal(err)
			}
			if rest := expectClosed(t, br, c, 2*time.Second); len(rest) != 0 {
				t.Errorf("extra bytes %q", rest)
			}
			eventually(t, "close counted", func() bool { return e.closedCount(reasonDone) == 1 })
			if e.count("relay_tunnels_opened_total", "", "") != 1 {
				t.Error("opened not counted")
			}
			if got := e.count("relay_tunnel_bytes_total", "direction", "client_to_upstream"); got != uint64(len(msg)) {
				t.Errorf("bytes up %d", got)
			}
			if got := e.count("relay_tunnel_bytes_total", "direction", "upstream_to_client"); got != uint64(len(msg)) {
				t.Errorf("bytes down %d", got)
			}
		})
	}
}

func TestHalfClose(t *testing.T) {
	for _, mode := range []struct {
		name string
		opts []option
	}{{"tls", []option{lateEcho}}, {"plain", []option{plain, lateEcho}}} {
		t.Run(mode.name, func(t *testing.T) {
			e := newEnv(t, mode.opts...)
			// Pipelined: the first tunnel bytes ride along with the request head.
			msg := "\x16\x03" + strings.Repeat("x", 5000)
			head, c, br := e.do(authed("img.test:443") + msg)
			if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
				t.Fatalf("got %q", head)
			}
			if err := closeWrite(c); err != nil {
				t.Fatal(err)
			}
			// The upstream answers only after it saw EOF.
			got := expectClosed(t, br, c, 3*time.Second)
			if string(got) != msg {
				t.Fatalf("got %d bytes back, want %d", len(got), len(msg))
			}
		})
	}
}

func TestErrorResponses(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		name, req, want, reason string
	}{
		{"garbage", "hello\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"host mismatch", "CONNECT img.test:443 HTTP/1.1\r\nHost: other.test:443\r\nProxy-Authorization: Bearer s3cret\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"host without port", "CONNECT img.test:443 HTTP/1.1\r\nHost: img.test\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"missing port", authed("img.test"), "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"absolute form", "CONNECT https://img.test:443 HTTP/1.1\r\nHost: https://img.test:443\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"absolute GET", "GET http://img.test/ HTTP/1.1\r\nHost: img.test\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"two credentials", authed("img.test:443")[:len(authed("img.test:443"))-2] + "Proxy-Authorization: Bearer s3cret\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"connect body", connectReq("img.test:443", "Content-Length: 5\r\n"), "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", reasonBadRequest},
		{"port 80", authed("img.test:80"), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonPort},
		{"port 8443 unauthenticated", connectReq("img.test:8443", ""), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonPort},
		{"private name", authed("private.test:443"), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonForbiddenAddr},
		{"private literal", authed("10.0.0.1:443"), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonForbiddenAddr},
		{"metadata literal", authed("169.254.169.254:443"), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonForbiddenAddr},
		{"v6 loopback", authed("[::1]:443"), "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", reasonForbiddenAddr},
		{"no credential", connectReq("img.test:443", ""), "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Bearer\r\nContent-Length: 0\r\n\r\n", reasonUnauthorized},
		{"wrong credential", connectReq("img.test:443", "Proxy-Authorization: Bearer nope\r\n"), "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Bearer\r\nContent-Length: 0\r\n\r\n", reasonUnauthorized},
		{"nxdomain", authed("missing.test:443"), "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", reasonUnreachable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := e.refusedCount(c.reason)
			head, conn, br := e.do(c.req)
			if head != c.want {
				t.Errorf("got %q, want %q", head, c.want)
			}
			expectClosed(t, br, conn, 2*time.Second)
			eventually(t, "refusal counted", func() bool { return e.refusedCount(c.reason) == before+1 })
		})
	}
}

func TestLiteralTargets(t *testing.T) {
	e := newEnv(t)
	for _, target := range []string{"127.0.0.1:443", "[::ffff:127.0.0.1]:443"} {
		head, _, _ := e.do("CONNECT " + target + " HTTP/1.1\r\nHost: " + strings.ToUpper(target) + "\r\nProxy-Authorization: bearer " + secret + "\r\n\r\n")
		if head != "HTTP/1.1 200 Connection established\r\n\r\n" {
			t.Errorf("%s: got %q", target, head)
		}
	}
	if e.resolver.calls.Load() != 0 {
		t.Error("IP literal looked up in DNS")
	}
}

func TestSelfAddrsBeatAllow(t *testing.T) {
	e := newEnv(t)
	e.dialer.Dialer.(*netguard.Dialer).Policy.SelfAddrs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	for _, target := range []string{"127.0.0.1:443", "img.test:443"} {
		if head, _, _ := e.do(authed(target)); head != "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" {
			t.Errorf("%s: got %q", target, head)
		}
	}
	if e.up.accepted.Load() != 0 {
		t.Error("reached the upstream")
	}
}

func TestAuthBeforeDial(t *testing.T) {
	e := newEnv(t)
	for _, req := range []string{
		connectReq("img.test:443", ""),
		connectReq("private.test:443", ""),
		connectReq("img.test:443", "Proxy-Authorization: Bearer wrong\r\n"),
		connectReq("img.test:80", ""),
	} {
		head, _, _ := e.do(req)
		if !strings.HasPrefix(head, "HTTP/1.1 407 ") && !strings.HasPrefix(head, "HTTP/1.1 403 ") {
			t.Fatalf("got %q", head)
		}
	}
	if n := e.resolver.calls.Load(); n != 0 {
		t.Errorf("%d DNS lookups before authentication", n)
	}
	if n := e.dialer.calls.Load(); n != 0 {
		t.Errorf("%d dials before authentication", n)
	}
	if n := e.up.accepted.Load(); n != 0 {
		t.Errorf("%d upstream connections before authentication", n)
	}
}

func TestAuthUnavailable(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) {
		c.Auth = authFunc(func(context.Context, string) error { return auth.ErrUnavailable })
	}))
	head, _, _ := e.do(authed("img.test:443"))
	if head != "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
	if e.dialer.calls.Load() != 0 {
		t.Error("dialed")
	}
}

func TestChallengesAreSanitized(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) {
		c.Auth = auth.Chain{fixedChallenges{"PrivateToken challenge=\"a\", token-key=\"b\"", "Bad\r\nX-Injected: 1", "", "PrivateToken challenge=\"c\", token-key=\"d\""}}
	}))
	head, _, _ := e.do(connectReq("img.test:443", ""))
	want := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
		"Proxy-Authenticate: PrivateToken challenge=\"a\", token-key=\"b\"\r\n" +
		"Proxy-Authenticate: PrivateToken challenge=\"c\", token-key=\"d\"\r\n" +
		"Content-Length: 0\r\n\r\n"
	if head != want {
		t.Errorf("got %q", head)
	}
}

type fixedChallenges []string

func (fixedChallenges) Authenticate(context.Context, string) error { return auth.ErrUnauthorized }
func (f fixedChallenges) Challenges() []string                     { return f }

func TestDialErrors(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{netguard.ErrTimeout, "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"},
		{netguard.ErrUnreachable, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"},
		{netguard.ErrResolve, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"},
		{netguard.ErrForbidden, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
		{errors.New("other"), "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"},
	} {
		e := newEnv(t, withConfig(func(cfg *Config) {
			cfg.Dialer = dialFunc(func(context.Context, string) (net.Conn, error) { return nil, c.err })
		}))
		if head, _, _ := e.do(authed("img.test:443")); head != c.want {
			t.Errorf("%v: got %q", c.err, head)
		}
	}
}

func TestRealDialerRefusedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	e := newEnv(t)
	e.dialer.Dialer.(*netguard.Dialer).Port = dead
	if head, _, _ := e.do(authed("img.test:443")); head != "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
}

func TestFirstBytesMustBeTLS(t *testing.T) {
	e := newEnv(t)
	head, c, br := e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	if _, err := io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n"); err != nil {
		t.Fatal(err)
	}
	if got := expectClosed(t, br, c, 2*time.Second); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	eventually(t, "close counted", func() bool { return e.closedCount(reasonNotTLS) == 1 })
	if n := e.up.received.Load(); n != 0 {
		t.Errorf("upstream got %d bytes", n)
	}

	// A client that closes before sending anything.
	head, c, br = e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	_ = closeWrite(c)
	expectClosed(t, br, c, 2*time.Second)
	eventually(t, "close counted", func() bool { return e.closedCount(reasonError) == 1 })
}

func TestByteLimit(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) { c.TunnelMaxBytes = 10000 }))
	head, c, br := e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	// 4000 up and 4000 echoed down fit; the next 4000 up do not.
	chunk := "\x16\x03" + strings.Repeat("a", 3998)
	_, _ = io.WriteString(c, chunk)
	got := make([]byte, len(chunk))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, strings.Repeat("b", 4000))
	rest := expectClosed(t, br, c, 2*time.Second)
	if len(rest) > 2000 {
		t.Errorf("got %d bytes past the limit", len(rest))
	}
	eventually(t, "close counted", func() bool { return e.closedCount(reasonBytes) == 1 })
}

func TestIdleTimeout(t *testing.T) {
	const idle = 200 * time.Millisecond
	e := newEnv(t, withConfig(func(c *Config) { c.TunnelIdle = idle }))
	head, c, br := e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	// Activity in either direction keeps the tunnel open well past the idle limit.
	start := time.Now()
	_, _ = io.WriteString(c, "\x16\x03")
	buf := make([]byte, 2)
	for time.Since(start) < 3*idle {
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("closed while active after %v: %v", time.Since(start), err)
		}
		time.Sleep(idle / 4)
		if _, err := io.WriteString(c, "ab"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	quiet := time.Now()
	expectClosed(t, br, c, 2*time.Second)
	if d := time.Since(quiet); d < idle/2 {
		t.Errorf("closed after %v of silence", d)
	}
	eventually(t, "close counted", func() bool { return e.closedCount(reasonIdle) == 1 })

	// The idle clock also runs before the first bytes.
	head, c, br = e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	expectClosed(t, br, c, 2*time.Second)
	eventually(t, "close counted", func() bool { return e.closedCount(reasonIdle) == 2 })
}

func TestLifetime(t *testing.T) {
	const lifetime = 300 * time.Millisecond
	e := newEnv(t, withConfig(func(c *Config) { c.TunnelLifetime = lifetime }))
	head, c, br := e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Fatalf("got %q", head)
	}
	start := time.Now()
	_, _ = io.WriteString(c, "\x16\x03")
	buf := make([]byte, 2)
	for {
		if _, err := io.ReadFull(br, buf); err != nil {
			break
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("lifetime not enforced")
		}
		time.Sleep(20 * time.Millisecond)
		if _, err := io.WriteString(c, "ab"); err != nil {
			break
		}
	}
	if d := time.Since(start); d < lifetime/2 {
		t.Errorf("closed after %v", d)
	}
	eventually(t, "close counted", func() bool { return e.closedCount(reasonLifetime) == 1 })
}

// holdTunnel opens a tunnel and leaves it open.
func (e *env) holdTunnel() net.Conn {
	e.t.Helper()
	head, c, _ := e.do(authed("img.test:443"))
	if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		e.t.Fatalf("got %q", head)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func TestPerClientLimit(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) {
		c.PerClientTunnels = 2
		c.RetryAfter = 1500 * time.Millisecond
	}))
	a := e.holdTunnel()
	e.holdTunnel()
	// The limit is checked before authentication: no credential needed to get 429.
	head, _, _ := e.do(connectReq("img.test:443", ""))
	if head != "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n" {
		t.Fatalf("got %q", head)
	}
	// Closing a tunnel frees its slot.
	_ = a.Close()
	eventually(t, "slot freed", func() bool {
		head, _, _ := e.do(authed("img.test:443"))
		return strings.HasPrefix(head, "HTTP/1.1 200 ")
	})
}

func TestGlobalTunnelLimit(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) { c.MaxTunnels = 1 }))
	e.holdTunnel()
	head, _, _ := e.do(authed("img.test:443"))
	if head != "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n" {
		t.Fatalf("got %q", head)
	}
	if e.refusedCount(reasonOverloaded) != 1 {
		t.Error("not counted")
	}
}

func TestDialLimit(t *testing.T) {
	d := newBlockingDialer()
	e := newEnv(t, withConfig(func(c *Config) {
		c.MaxDials = 1
		c.Dialer = d
	}))
	finish := e.startBlocked(d)
	head, _, _ := e.do(authed("img.test:443"))
	if head != "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
	if head := finish(); !strings.HasPrefix(head, "HTTP/1.1 502 ") {
		t.Errorf("first got %q", head)
	}
	eventually(t, "dial slot freed", func() bool { return e.srv.dials.n.Load() == 0 })
}

func TestPerClientDialLimit(t *testing.T) {
	d := newBlockingDialer()
	e := newEnv(t, withConfig(func(c *Config) {
		c.PerClientDials = 1
		c.Dialer = d
	}))
	finish := e.startBlocked(d)
	head, _, _ := e.do(authed("img.test:443"))
	if head != "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
	if e.refusedCount(reasonRateLimited) != 1 {
		t.Error("not counted")
	}
	if head := finish(); !strings.HasPrefix(head, "HTTP/1.1 502 ") {
		t.Errorf("first got %q", head)
	}
	eventually(t, "dial slot freed", func() bool {
		e.srv.dialsPer.mu.Lock()
		defer e.srv.dialsPer.mu.Unlock()
		return len(e.srv.dialsPer.n) == 0
	})
}

// TestLimitsSpendNoToken checks the contract in docs/protocol.md: parsing, port and concurrency
// checks run before the token is looked at, so these refusals never call the authenticator.
func TestLimitsSpendNoToken(t *testing.T) {
	const (
		badRequest  = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
		forbidden   = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
		tooMany     = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n"
		unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
	)
	cases := []struct {
		name    string
		cfg     func(c *Config, d *blockingDialer)
		prepare func(e *env, d *blockingDialer)
		req     string
		want    string
	}{
		{"bad request", nil, nil,
			"CONNECT img.test:443 HTTP/1.1\r\nHost: other.test:443\r\nProxy-Authorization: Bearer " + secret + "\r\n\r\n", badRequest},
		{"port", nil, nil, authed("img.test:80"), forbidden},
		{"per-client tunnels", func(c *Config, _ *blockingDialer) { c.PerClientTunnels = 1 },
			func(e *env, _ *blockingDialer) { e.holdTunnel() }, authed("img.test:443"), tooMany},
		{"per-client dials", func(c *Config, d *blockingDialer) { c.PerClientDials = 1; c.Dialer = d },
			func(e *env, d *blockingDialer) { e.startBlocked(d) }, authed("img.test:443"), tooMany},
		{"max tunnels", func(c *Config, _ *blockingDialer) { c.MaxTunnels = 1 },
			func(e *env, _ *blockingDialer) { e.holdTunnel() }, authed("img.test:443"), unavailable},
		{"max dials", func(c *Config, d *blockingDialer) { c.MaxDials = 1; c.Dialer = d },
			func(e *env, d *blockingDialer) { e.startBlocked(d) }, authed("img.test:443"), unavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			d := newBlockingDialer()
			e := newEnv(t, withConfig(func(c *Config) {
				inner := c.Auth
				c.Auth = authFunc(func(ctx context.Context, v string) error {
					calls.Add(1)
					return inner.Authenticate(ctx, v)
				})
				if tc.cfg != nil {
					tc.cfg(c, d)
				}
			}))
			if tc.prepare != nil {
				tc.prepare(e, d)
			}
			before := calls.Load()
			if head, _, _ := e.do(tc.req); head != tc.want {
				t.Fatalf("got %q, want %q", head, tc.want)
			}
			if n := calls.Load() - before; n != 0 {
				t.Errorf("%d Authenticate calls for a refusal that must not spend a token", n)
			}
		})
	}
}

func TestSlowLoris(t *testing.T) {
	const headTimeout = 200 * time.Millisecond
	e := newEnv(t, withConfig(func(c *Config) { c.HeadTimeout = headTimeout }))
	c := e.dial()
	start := time.Now()
	_, _ = io.WriteString(c, "CONNECT img.test:443 HTTP/1.1\r\nHost: img")
	got := expectClosed(t, c, c, 2*time.Second)
	if len(got) != 0 {
		t.Errorf("got %q", got)
	}
	if d := time.Since(start); d < headTimeout/2 {
		t.Errorf("closed after %v", d)
	}
	eventually(t, "counted", func() bool { return e.count("relay_request_head_failures_total", "", "") == 1 })
}

func TestHandshakeTimeout(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) { c.HandshakeTimeout = 200 * time.Millisecond }))
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	expectClosed(t, c, c, 2*time.Second)
	eventually(t, "counted", func() bool { return e.count("relay_tls_handshake_failures_total", "", "") == 1 })
}

func TestOversizeHead(t *testing.T) {
	e := newEnv(t)
	head, c, br := e.do(connectReq("img.test:443", "X-Pad: "+strings.Repeat("p", DefaultMaxHeadBytes)+"\r\n"))
	if head != "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
	expectClosed(t, br, c, 2*time.Second)
}

func TestACMEConnectionClosed(t *testing.T) {
	e := newEnv(t)
	c := e.dial(ACMEProtocol)
	if p := c.(*tls.Conn).ConnectionState().NegotiatedProtocol; p != ACMEProtocol {
		t.Fatalf("negotiated %q", p)
	}
	_, _ = io.WriteString(c, authed("img.test:443"))
	if got := expectClosed(t, c, c, 2*time.Second); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

func TestTLSSettings(t *testing.T) {
	e := newEnv(t)
	_, pool := certificate(t)
	// No TLS 1.1.
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	old := tls.Client(raw, &tls.Config{ServerName: "relay.test", RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}) //nolint:gosec // testing that old versions fail
	if err := old.Handshake(); err == nil {
		t.Error("TLS 1.1 accepted")
	}
	_ = old.Close()

	// No session tickets: a second connection with a session cache does not resume.
	cache := tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		raw, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(raw, &tls.Config{ServerName: "relay.test", RootCAs: pool, ClientSessionCache: cache, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(tc, "GET /healthz HTTP/1.1\r\nHost: relay.test\r\n\r\n")
		_, _ = io.ReadAll(tc)
		if tc.ConnectionState().DidResume {
			t.Errorf("connection %d resumed", i)
		}
		_ = tc.Close()
	}

	cfg := TLSConfig(nil)
	if !cfg.SessionTicketsDisabled || cfg.MinVersion != tls.VersionTLS12 || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Errorf("config %+v", cfg)
	}
}

func TestHTTPHandler(t *testing.T) {
	e := newEnv(t)
	type result struct {
		StatusCode    int
		ContentLength int64
		Close         bool
		Header        http.Header
	}
	resp := func(raw string) (result, string) {
		t.Helper()
		c := e.dial()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, raw)
		br := bufio.NewReader(c)
		r, err := http.ReadResponse(br, nil)
		for err == nil && r.StatusCode == http.StatusContinue {
			r, err = http.ReadResponse(br, nil)
		}
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return result{r.StatusCode, r.ContentLength, r.Close, r.Header}, string(b)
	}

	r, body := resp("GET /healthz HTTP/1.1\r\nHost: relay.test\r\n\r\n")
	if r.StatusCode != 200 || body != "ok" || r.ContentLength != 2 || !r.Close || r.Header.Get("Date") == "" {
		t.Errorf("healthz: %d %q %+v", r.StatusCode, body, r.Header)
	}
	if r.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("sniffed %q", r.Header.Get("Content-Type"))
	}

	r, body = resp("POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 5\r\n\r\nhello")
	if r.StatusCode != 200 || body != "hello" || r.Header.Get("X-TLS") != "true" {
		t.Errorf("echo: %d %q %v", r.StatusCode, body, r.Header)
	}
	if ap, err := netip.ParseAddrPort(r.Header.Get("X-Remote")); err != nil || !ap.Addr().IsLoopback() {
		t.Errorf("remote %q", r.Header.Get("X-Remote"))
	}

	r, body = resp("POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\nabc")
	if r.StatusCode != 200 || body != "abc" {
		t.Errorf("expect: %d %q", r.StatusCode, body)
	}

	r, body = resp("HEAD /healthz HTTP/1.1\r\nHost: relay.test\r\n\r\n")
	if r.StatusCode != 200 || body != "" {
		t.Errorf("head: %d %q", r.StatusCode, body)
	}

	for _, c := range []struct {
		raw  string
		code int
	}{
		{"GET /nope HTTP/1.1\r\nHost: relay.test\r\n\r\n", 404},
		{"POST /echo HTTP/1.1\r\nHost: relay.test\r\n\r\n", 411},
		{"POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 70000\r\n\r\n", 413},
		{"POST /echo HTTP/1.1\r\nHost: relay.test\r\nTransfer-Encoding: chunked\r\n\r\n", 400},
		{"POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 1\r\nExpect: magic\r\n\r\nx", 417},
		{"GET /big HTTP/1.1\r\nHost: relay.test\r\n\r\n", 500},
		{"GET /nocontent HTTP/1.1\r\nHost: relay.test\r\n\r\n", 204},
		{"GET * HTTP/1.1\r\nHost: relay.test\r\n\r\n", 400},
		{"GET /%zz HTTP/1.1\r\nHost: relay.test\r\n\r\n", 400},
	} {
		if r, _ := resp(c.raw); r.StatusCode != c.code {
			t.Errorf("%q: got %d want %d", c.raw, r.StatusCode, c.code)
		}
	}
}

func TestHTTPBodyTimeout(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) { c.HeadTimeout = 200 * time.Millisecond }))
	c := e.dial()
	_, _ = io.WriteString(c, "POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 10\r\n\r\nabc")
	if got := expectClosed(t, c, c, 2*time.Second); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

// TestHTTPShortBody: a body shorter than its Content-Length closes the connection without calling
// the handler, and the claimed length is not allocated up front.
func TestHTTPShortBody(t *testing.T) {
	var called atomic.Bool
	e := newEnv(t, withConfig(func(c *Config) {
		c.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called.Store(true) })
	}))
	c := e.dial()
	_, _ = io.WriteString(c, "POST /echo HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 60000\r\n\r\nabc")
	if err := closeWrite(c); err != nil {
		t.Fatal(err)
	}
	if got := expectClosed(t, c, c, 2*time.Second); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	eventually(t, "counted", func() bool { return e.count("relay_request_head_failures_total", "", "") == 1 })
	if called.Load() {
		t.Error("handler called with a short body")
	}
}

func TestNoHandler(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) { c.Handler = nil }))
	if head, _, _ := e.do("GET /healthz HTTP/1.1\r\nHost: relay.test\r\n\r\n"); head != "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
}

func slogText(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// syncBuffer is a goroutine-safe log sink.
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

func TestPanicIsContained(t *testing.T) {
	var logs syncBuffer
	e := newEnv(t, withConfig(func(c *Config) { c.Logger = slogText(&logs) }))
	head, c, br := e.do("GET /panic HTTP/1.1\r\nHost: relay.test\r\n\r\n")
	if head != "" {
		t.Errorf("got %q", head)
	}
	expectClosed(t, br, c, 2*time.Second)
	eventually(t, "panic counted", func() bool { return e.count("relay_panics_total", "", "") == 1 })
	if s := logs.String(); strings.Contains(s, "secret") || strings.Contains(s, "127.0.0.1") || !strings.Contains(s, "panic") {
		t.Errorf("log %q", s)
	}
	// Still serving.
	if head, _, _ := e.do(authed("img.test:443")); !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Errorf("after panic: %q", head)
	}
}

func TestShutdown(t *testing.T) {
	t.Run("graceful", func(t *testing.T) {
		e := newEnv(t, lateEcho)
		head, c, br := e.do(authed("img.test:443") + "\x16\x03abc")
		if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
			t.Fatalf("got %q", head)
		}
		done := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done <- e.srv.Shutdown(ctx)
		}()
		// Listener closes: new connections fail.
		eventually(t, "listener closed", func() bool {
			c, err := net.Dial("tcp", e.addr)
			if err == nil {
				_ = c.Close()
			}
			return err != nil
		})
		// The open tunnel still works and ends normally.
		_ = closeWrite(c)
		if got := expectClosed(t, br, c, 3*time.Second); string(got) != "\x16\x03abc" {
			t.Errorf("got %q", got)
		}
		if err := <-done; err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	})
	t.Run("forced half-closed", func(t *testing.T) {
		// The client half-closed and the upstream stays silent with its side open: the tunnel
		// waits in a read on the upstream, which closing the client connection does not end.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gotEOF := make(chan struct{})
		hold := make(chan struct{})
		upDone := make(chan struct{})
		go func() {
			defer close(upDone)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(io.Discard, c)
			close(gotEOF)
			<-hold
		}()
		t.Cleanup(func() {
			close(hold)
			_ = ln.Close()
			<-upDone
		})
		e := newEnv(t, withConfig(func(c *Config) {
			c.TunnelIdle = time.Minute
			c.TunnelLifetime = time.Minute
			c.Dialer = dialFunc(func(ctx context.Context, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ln.Addr().String())
			})
		}))
		head, c, _ := e.do(authed("img.test:443") + "\x16\x03abc")
		if !strings.HasPrefix(head, "HTTP/1.1 200 ") {
			t.Fatalf("got %q", head)
		}
		if err := closeWrite(c); err != nil {
			t.Fatal(err)
		}
		select {
		case <-gotEOF:
		case <-time.After(5 * time.Second):
			t.Fatal("upstream never saw the half-close")
		}
		closed := make(chan struct{})
		go func() {
			_ = e.srv.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close still waiting on a half-closed tunnel")
		}
		if n := e.closedCount(reasonShutdown); n != 1 {
			t.Errorf("shutdown closes counted: %d", n)
		}
	})
	t.Run("forced", func(t *testing.T) {
		e := newEnv(t)
		c := e.holdTunnel()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := e.srv.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Shutdown: %v", err)
		}
		expectClosed(t, c, c, 2*time.Second)
		eventually(t, "close counted", func() bool { return e.closedCount(reasonShutdown) == 1 })
		if err := e.srv.Serve(nil); !errors.Is(err, ErrServerClosed) {
			t.Errorf("Serve after shutdown: %v", err)
		}
	})
}

func TestPanicInAuthOrDialReleasesSlots(t *testing.T) {
	for _, where := range []string{"auth", "dial"} {
		t.Run(where, func(t *testing.T) {
			var panicked atomic.Bool
			e := newEnv(t, withConfig(func(c *Config) {
				c.MaxDials = 1
				c.PerClientTunnels = 1
				c.MaxTunnels = 1
				if where == "auth" {
					inner := c.Auth
					c.Auth = authFunc(func(ctx context.Context, v string) error {
						if panicked.CompareAndSwap(false, true) {
							panic("auth exploded")
						}
						return inner.Authenticate(ctx, v)
					})
				} else {
					inner := c.Dialer
					c.Dialer = dialFunc(func(ctx context.Context, host string) (net.Conn, error) {
						if panicked.CompareAndSwap(false, true) {
							panic("dial exploded")
						}
						return inner.Dial(ctx, host)
					})
				}
			}))
			_, c, br := e.do(authed("img.test:443"))
			expectClosed(t, br, c, 2*time.Second)
			eventually(t, "panic counted", func() bool { return e.count("relay_panics_total", "", "") == 1 })
			if head, _, _ := e.do(authed("img.test:443")); !strings.HasPrefix(head, "HTTP/1.1 200 ") {
				t.Errorf("after panic: %q", head)
			}
		})
	}
}

func TestPerClientConns(t *testing.T) {
	e := newEnv(t, plain, withConfig(func(c *Config) { c.PerClientConns = 1 }))
	first := e.dial()
	_, _ = io.WriteString(first, "CONNECT img")
	eventually(t, "conn tracked", func() bool { return e.count("relay_connections_total", "", "") == 1 })
	second := e.dial()
	expectClosed(t, second, second, 2*time.Second)
	_ = first.Close()
	// The slot comes back once the first connection is gone.
	eventually(t, "slot released", func() bool {
		head, _, _ := e.do(authed("img.test:443"))
		return strings.HasPrefix(head, "HTTP/1.1 200 ")
	})
}

func TestMaxConns(t *testing.T) {
	e := newEnv(t, plain, withConfig(func(c *Config) { c.MaxConns = 1 }))
	first := e.dial()
	_, _ = io.WriteString(first, "CONNECT img")
	eventually(t, "conn tracked", func() bool { return e.count("relay_connections_total", "", "") == 1 })
	second := e.dial()
	expectClosed(t, second, second, 2*time.Second)
	if e.count("relay_connections_refused_total", "", "") != 1 {
		t.Error("not counted")
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{Dialer: dialFunc(nil)}); err == nil {
		t.Error("no auth accepted")
	}
	if _, err := New(Config{Auth: auth.None{}}); err == nil {
		t.Error("no dialer accepted")
	}
	s, err := New(Config{Auth: auth.None{}, Dialer: dialFunc(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.TunnelMaxBytes != DefaultTunnelMaxBytes || s.cfg.TunnelIdle != DefaultTunnelIdle ||
		s.cfg.TunnelLifetime != DefaultTunnelLifetime || s.cfg.PerClientTunnels != DefaultPerClientTunnels ||
		s.cfg.MaxDials != DefaultMaxDials || s.cfg.MaxTunnels != DefaultMaxTunnels || s.cfg.MaxHeadBytes != DefaultMaxHeadBytes {
		t.Errorf("defaults not applied: %+v", s.cfg)
	}
	if s.cfg.PerClientDials != DefaultPerClientDials || s.cfg.MaxConns != DefaultMaxConns ||
		s.cfg.PerClientConns != DefaultPerClientConns {
		t.Errorf("defaults not applied: %+v", s.cfg)
	}
	if s.retryAfter() != "1" {
		t.Errorf("retry after %q", s.retryAfter())
	}
	_ = s.Close()
}

func TestConnLimitsFollowTunnelLimits(t *testing.T) {
	s, err := New(Config{Auth: auth.None{}, Dialer: dialFunc(nil), Metrics: metrics.NewRegistry(),
		MaxTunnels: 10000, PerClientTunnels: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if s.cfg.MaxConns != 40000 || s.cfg.PerClientConns != 400 {
		t.Errorf("MaxConns %d, PerClientConns %d", s.cfg.MaxConns, s.cfg.PerClientConns)
	}
}

func TestManyTunnelsNoLeak(t *testing.T) {
	e := newEnv(t, withConfig(func(c *Config) {
		c.TunnelIdle = 300 * time.Millisecond
		c.PerClientTunnels = 100
		c.PerClientDials = 100
	}))
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", e.addr)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			_, pool := certificate(t)
			tc := tls.Client(c, &tls.Config{ServerName: "relay.test", RootCAs: pool, MinVersion: tls.VersionTLS12})
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(tc, authed("img.test:443"))
			br := bufio.NewReader(tc)
			if head := readResponseHead(t, br); !strings.HasPrefix(head, "HTTP/1.1 200 ") {
				t.Errorf("got %q", head)
				return
			}
			switch i % 3 {
			case 0: // clean end
				_, _ = io.WriteString(tc, "\x16\x03xyz")
				_ = tc.CloseWrite()
				_, _ = io.ReadAll(br)
			case 1: // abrupt client close mid-tunnel
				_, _ = io.WriteString(tc, "\x16\x03xyz")
				buf := make([]byte, 5)
				_, _ = io.ReadFull(br, buf)
			case 2: // idle until the relay closes it
				_, _ = io.ReadAll(br)
			}
		}()
	}
	wg.Wait()
	eventually(t, "all tunnels closed", func() bool {
		var n uint64
		for _, r := range []string{reasonDone, reasonError, reasonIdle} {
			n += e.closedCount(r)
		}
		return n == 30
	})
	eventually(t, "connections released", func() bool {
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		return len(e.srv.conns) == 0 && len(e.srv.perClient.n) == 0 && len(e.srv.dialsPer.n) == 0 &&
			e.srv.tunnels.n.Load() == 0 && e.srv.dials.n.Load() == 0
	})
}
