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
		_, _, err = c.Directory(context.Background())
		srv.Close()
		if (err == nil) != tc.ok {
			t.Errorf("issuer %q batch %q: %v", tc.issuer, tc.batch, err)
		}
	}
}
