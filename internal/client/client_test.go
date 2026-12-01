package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/privacypass"
	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
)

// fakeRelay is a stand-in for the relay core: CONNECT goes through the Authenticator and then to
// the requested address (no destination rules), everything else to the issuer handler. It counts
// TLS handshakes to check that the client uses a new connection per request.
type fakeRelay struct {
	srv        *httptest.Server
	iss        *privacypass.Issuer
	handshakes atomic.Int32
	resumed    atomic.Int32
}

const relayName = "example.com" // the name in httptest's certificate

func newFakeRelay(t *testing.T, mod func(*privacypass.Config)) *fakeRelay {
	t.Helper()
	gen := &pptest.Generator{}
	cfg := privacypass.Config{
		PublicName:  relayName,
		KeyDir:      filepath.Join(t.TempDir(), "keys"),
		PoWBits:     6,
		BatchMax:    4,
		Metrics:     metrics.NewRegistry(),
		GenerateKey: gen.Generate,
	}
	if mod != nil {
		mod(&cfg)
	}
	iss, err := privacypass.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = iss.Close() })
	r := &fakeRelay{iss: iss}
	issuer := iss.Handler()
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect {
			issuer.ServeHTTP(w, req)
			return
		}
		if err := iss.Authenticate(req.Context(), req.Header.Get("Proxy-Authorization")); err != nil {
			code := http.StatusServiceUnavailable
			if errors.Is(err, auth.ErrUnauthorized) {
				code = http.StatusProxyAuthRequired
				for _, c := range iss.Challenges() {
					w.Header().Add("Proxy-Authenticate", c)
				}
			}
			w.WriteHeader(code)
			return
		}
		up, err := net.Dial("tcp", req.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\n")
		go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
		_, _ = io.Copy(conn, up)
		_ = conn.Close()
	}))
	r.srv.TLS = &tls.Config{
		SessionTicketsDisabled: true,
		NextProtos:             []string{"http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			r.handshakes.Add(1)
			if cs.DidResume {
				r.resumed.Add(1)
			}
			return nil
		},
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRelay) client(t *testing.T) *Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(r.srv.Certificate())
	target := x509.NewCertPool()
	target.AddCert(r.srv.Certificate()) // the image host uses the same test certificate
	c, err := New(Config{
		RelayAddr: r.srv.Listener.Addr().String(),
		RelayName: relayName,
		RootCAs:   pool,
		TargetTLS: &tls.Config{RootCAs: target, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newImageHost(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/img.png" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 1234)))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestFetchTokensAndTunnel(t *testing.T) {
	relay := newFakeRelay(t, nil)
	c := relay.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	toks, err := c.FetchTokens(ctx, 6) // batches of 4 and 2
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 6 {
		t.Fatalf("%d tokens", len(toks))
	}
	// Directory, then per batch a challenge and the batch: 1 + 2*2 connections.
	if relay.handshakes.Load() != 5 || relay.resumed.Load() != 0 {
		t.Fatalf("%d handshakes, %d resumed", relay.handshakes.Load(), relay.resumed.Load())
	}

	img := newImageHost(t)
	res, err := c.Get(ctx, toks[0].AuthorizationValue(), img.URL+"/img.png", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || res.Bytes != 1234 {
		t.Fatalf("%+v", res)
	}
	// The token is spent.
	_, err = c.Get(ctx, toks[0].AuthorizationValue(), img.URL+"/img.png", 1<<20)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusProxyAuthRequired {
		t.Fatalf("spent token: %v", err)
	}
	// Another token works, on a new connection.
	conn, err := c.Tunnel(ctx, toks[1].AuthorizationValue(), img.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if relay.resumed.Load() != 0 {
		t.Fatal("a TLS session was resumed")
	}
}

func TestFetchTokensPoWOff(t *testing.T) {
	relay := newFakeRelay(t, func(c *privacypass.Config) { c.PoWBits = 0 })
	toks, err := relay.client(t).FetchTokens(context.Background(), 1)
	if err != nil || len(toks) != 1 {
		t.Fatalf("%v", err)
	}
}

func TestFetchTokensLimited(t *testing.T) {
	relay := newFakeRelay(t, func(c *privacypass.Config) { c.IssuancePerDay = 3 })
	_, err := relay.client(t).FetchTokens(context.Background(), 4)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusTooManyRequests || se.RetryAfter == "" {
		t.Fatalf("over limit: %v", err)
	}
}

func TestClientErrors(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	relay := newFakeRelay(t, nil)
	c := relay.client(t)
	ctx := context.Background()
	if _, err := c.FetchTokens(ctx, 0); err == nil {
		t.Fatal("n=0 accepted")
	}
	if _, err := c.Get(ctx, "", "http://example.com/", 1); err == nil {
		t.Fatal("http URL accepted")
	}
	_, err := c.Tunnel(ctx, "", "example.com:443")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusProxyAuthRequired || !strings.Contains(se.Error(), "407") {
		t.Fatalf("no token: %v", err)
	}
	// A client whose clock is before every key finds no usable key.
	early := relay.client(t)
	early.cfg.Now = func() time.Time { return time.Unix(0, 0) }
	if _, _, err := early.Directory(ctx); err == nil {
		t.Fatal("key from the future used")
	}
	// Untrusted relay certificate.
	bad, _ := New(Config{RelayAddr: relay.srv.Listener.Addr().String(), RelayName: relayName})
	if _, err := bad.FetchTokens(ctx, 1); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if BearerAuthorization("s") != "Bearer s" {
		t.Fatal("bearer")
	}
}

// Issuance URIs from the directory must be paths on the relay.
func TestDirectoryRequestURIs(t *testing.T) {
	relay := newFakeRelay(t, nil)
	var served privacypass.Directory
	if err := json.Unmarshal(relay.iss.DirectoryJSON(), &served); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		issuer, batch string
		ok            bool
	}{
		{"/token-request", "/v1/token-batch", true},
		{"/token-request", "", true},
		{"https://evil.example/token-request", "/v1/token-batch", false},
		{"//evil.example/token-request", "/v1/token-batch", false},
		{"token-request", "/v1/token-batch", false},
		{"", "/v1/token-batch", false},
		{"/token-request", "//evil.example/batch", false},
		{"/token-request", "@evil.example/batch", false},
		{"/token-request", `/\evil.example/batch`, true}, // a path on the relay, however odd
		{"https://example.com/token-request", "/v1/token-batch", false},
		{"/token-request", "/v1/token-batch#frag", true},
		{"/%zz", "/v1/token-batch", false},
	}
	for _, tc := range cases {
		d := served
		d.IssuerRequestURI, d.BatchRequestURI = tc.issuer, tc.batch
		body, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		}))
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		c, err := New(Config{RelayAddr: srv.Listener.Addr().String(), RelayName: relayName, RootCAs: pool})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := c.Directory(context.Background())
		srv.Close()
		if (err == nil) != tc.ok {
			t.Errorf("issuer %q batch %q: %v", tc.issuer, tc.batch, err)
		}
		if err == nil {
			for _, u := range []string{got.IssuerRequestURI, got.BatchRequestURI} {
				if u != "" && !strings.HasPrefix(u, "https://"+relayName+"/") {
					t.Errorf("issuer %q batch %q: resolved to %q", tc.issuer, tc.batch, u)
				}
			}
		}
	}
	if u, err := resolveRelayURI("https://"+relayName+privacypass.DirectoryPath, "/a/../token-request?x=1#f"); err != nil ||
		u != "https://"+relayName+"/token-request?x=1" {
		t.Fatalf("resolved %q, %v", u, err)
	}
}

// directoryServer serves body as the issuer directory and passes everything else to next.
func directoryServer(t *testing.T, body []byte, next http.Handler) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == privacypass.DirectoryPath {
			_, _ = w.Write(body)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c, err := New(Config{RelayAddr: srv.Listener.Addr().String(), RelayName: relayName, RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDirectoryTooManyKeys(t *testing.T) {
	relay := newFakeRelay(t, nil)
	var d privacypass.Directory
	if err := json.Unmarshal(relay.iss.DirectoryJSON(), &d); err != nil {
		t.Fatal(err)
	}
	key := d.TokenKeys[0]
	for _, n := range []int{privacypass.MaxPublished, privacypass.MaxPublished + 1} {
		d.TokenKeys = nil
		for range n {
			d.TokenKeys = append(d.TokenKeys, key)
		}
		body, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = directoryServer(t, body, relay.iss.Handler()).Directory(context.Background())
		if (err == nil) != (n <= privacypass.MaxPublished) {
			t.Fatalf("%d keys: %v", n, err)
		}
	}
}

// Without otus-batch-request-uri the client fetches one token per request at issuer-request-uri.
func TestFetchTokensWithoutBatch(t *testing.T) {
	relay := newFakeRelay(t, nil)
	var d privacypass.Directory
	if err := json.Unmarshal(relay.iss.DirectoryJSON(), &d); err != nil {
		t.Fatal(err)
	}
	d.BatchRequestURI = ""
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var single, batch atomic.Int32
	issuer := relay.iss.Handler()
	c := directoryServer(t, body, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case privacypass.TokenRequestPath:
			single.Add(1)
		case privacypass.BatchPath:
			batch.Add(1)
		}
		issuer.ServeHTTP(w, r)
	}))
	toks, err := c.FetchTokens(context.Background(), 3)
	if err != nil || len(toks) != 3 {
		t.Fatalf("%d tokens: %v", len(toks), err)
	}
	if single.Load() != 3 || batch.Load() != 0 {
		t.Fatalf("%d single, %d batch requests", single.Load(), batch.Load())
	}
	for _, tok := range toks {
		if err := relay.iss.Authenticate(context.Background(), tok.AuthorizationValue()); err != nil {
			t.Fatal(err)
		}
	}
}

// Cancelling a context without a deadline unblocks Tunnel and Get while they wait for a reply.
func TestCancelWithoutDeadline(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	hang.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	hang.StartTLS()
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(release) }) // runs first: lets the handlers return before Close waits for them
	pool := x509.NewCertPool()
	pool.AddCert(hang.Certificate())
	cfg := Config{
		RelayAddr: hang.Listener.Addr().String(),
		RelayName: relayName,
		RootCAs:   pool,
		TargetTLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	within := func(name string, f func(context.Context) error) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		done := make(chan error, 1)
		go func() { done <- f(ctx) }()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: not unblocked by cancel", name)
		}
	}
	// The relay never answers the CONNECT.
	within("Tunnel", func(ctx context.Context) error {
		_, err := c.Tunnel(ctx, "", "example.com:443")
		return err
	})
	// A relay that connects, to an image host that never answers the GET.
	relay := newFakeRelay(t, nil)
	toks, err := relay.client(t).FetchTokens(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	rc := relay.client(t)
	rc.cfg.TargetTLS = cfg.TargetTLS
	within("Get", func(ctx context.Context) error {
		_, err := rc.Get(ctx, toks[0].AuthorizationValue(), hang.URL+"/img.png", 1<<20)
		return err
	})
}

// A caller that gave up does not wait for the relay: closeTunnel neither half-closes nor reads.
func TestCloseTunnelAfterCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := time.Now()
	closeTunnel(ctx, c) // the peer never closes: a drain would wait for closeLinger
	if d := time.Since(start); d > closeLinger/2 {
		t.Errorf("closeTunnel waited %v after cancel", d)
	}
	_ = s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := s.Read(make([]byte, 1)); !isTimeout(err) {
		t.Errorf("peer read %v, want a timeout (no half-close)", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
