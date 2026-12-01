package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/netguard"
)

// stallingACME is an ACME CA that takes every request and never answers it until the request is
// cancelled.
type stallingACME struct {
	srv     *httptest.Server
	started chan struct{} // closed at the first request
	once    sync.Once
	open    atomic.Int32 // requests still waiting
}

func newStallingACME(t *testing.T) *stallingACME {
	a := &stallingACME{started: make(chan struct{})}
	release := make(chan struct{})
	a.srv = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		a.open.Add(1)
		defer a.open.Add(-1)
		a.once.Do(func() { close(a.started) })
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		a.srv.Close()
	})
	return a
}

func acmeEnv(t *testing.T) map[string]string {
	env := plainEnv()
	delete(env, "RELAY_UNSAFE_PLAINTEXT")
	env["RELAY_ACME"] = "true"
	env["RELAY_PUBLIC_NAME"] = "relay.example.com"
	env["RELAY_ACME_CACHE_DIR"] = filepath.Join(t.TempDir(), "acme")
	return env
}

// A handshake gives up when its own context ends, while the CA stalls; the issuance goes on in
// the background until the relay stops it.
func TestACMEHandshakeGivesUp(t *testing.T) {
	ca := newStallingACME(t)
	cfg := loadEnv(t, acmeEnv(t))
	cfg.ACMEDirectoryURL = ca.srv.URL
	acmeCtx, stopACME := context.WithCancel(t.Context())
	defer stopACME()
	tc, err := serverTLS(acmeCtx, cfg, discardLogger())
	if err != nil {
		t.Fatal(err)
	}

	cc, sc := tcpPair(t)
	go func() {
		_ = tls.Client(cc, &tls.Config{ServerName: cfg.PublicName, InsecureSkipVerify: true}).Handshake() //nolint:gosec // test
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = tls.Server(sc, tc).HandshakeContext(ctx)
	if err == nil {
		t.Fatal("handshake succeeded without a certificate")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("handshake took %v with a stalled CA", d)
	}
	select {
	case <-ca.started:
	default:
		t.Fatal("the CA was never asked")
	}
	if ca.open.Load() == 0 {
		t.Fatal("the issuance did not go on after the handshake gave up")
	}
	stopACME()
	waitFor(t, func() bool { return ca.open.Load() == 0 }, "the request to the CA to end")
}

// Shutdown does not wait for a stalled CA: the handshake waiting for it ends.
func TestACMEStallDoesNotBlockShutdown(t *testing.T) {
	ca := newStallingACME(t)
	cfg := loadEnv(t, acmeEnv(t))
	cfg.ACMEDirectoryURL = ca.srv.URL
	cfg.ShutdownTimeout = time.Minute

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addrs := make(chan Addrs, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, &bytes.Buffer{}, Options{
			Ready:   func(a Addrs) { addrs <- a },
			Metrics: metrics.NewRegistry(),
		})
	}()
	a := <-addrs
	c, err := net.Dial("tcp", a.Main.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: cfg.PublicName, InsecureSkipVerify: true}).Handshake() //nolint:gosec // test
	}()
	<-ca.started

	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waits for the stalled CA")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	waitFor(t, func() bool { return ca.open.Load() == 0 }, "the request to the CA to end")
}

// The addresses RELAY_PUBLIC_NAME resolves to count as the machine's own, at every refresh. A
// failed lookup keeps the last ones and warns once; loopback is left out.
func TestPublicNameIsSelf(t *testing.T) {
	var (
		mu    sync.Mutex
		ans   []netip.Addr
		fail  bool
		calls int
	)
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if network != "ip" || host != "relay.example.com" {
			t.Errorf("lookup %s %s", network, host)
		}
		if fail {
			return nil, errors.New("no such host")
		}
		return ans, nil
	}
	set := func(f bool, addrs ...string) {
		mu.Lock()
		defer mu.Unlock()
		fail = f
		ans = nil
		for _, a := range addrs {
			ans = append(ans, netip.MustParseAddr(a))
		}
	}
	var logs bytes.Buffer
	self := &selfName{name: "relay.example.com", lookup: lookup, logger: textLogger(&logs)}
	host := netguard.NewHostAddrs(self.hostAddrs)

	set(false, "198.51.100.7", "127.0.0.1")
	if err := host.Refresh(); err != nil {
		t.Fatal(err)
	}
	if !host.Contains(netip.MustParseAddr("198.51.100.7")) || host.Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Error("first lookup not applied")
	}
	set(false, "198.51.100.8")
	if err := host.Refresh(); err != nil {
		t.Fatal(err)
	}
	if !host.Contains(netip.MustParseAddr("198.51.100.8")) || host.Contains(netip.MustParseAddr("198.51.100.7")) {
		t.Error("refresh did not look the name up again")
	}
	set(true)
	for range 3 {
		if err := host.Refresh(); err != nil {
			t.Fatalf("a failed lookup failed the refresh: %v", err)
		}
	}
	if !host.Contains(netip.MustParseAddr("198.51.100.8")) {
		t.Error("a failed lookup dropped the last addresses")
	}
	if n := strings.Count(logs.String(), "could not resolve RELAY_PUBLIC_NAME"); n != 1 {
		t.Errorf("%d warnings, want 1: %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "no such host") {
		t.Error("the lookup error was logged")
	}
	if calls != 5 {
		t.Errorf("%d lookups, want 5", calls)
	}

	// Without a name nothing is looked up.
	none := &selfName{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("looked up an empty name")
		return nil, nil
	}}
	if got := none.resolve(); got != nil {
		t.Errorf("no name: %v", got)
	}
}

// In the running relay, a tunnel to an address of RELAY_PUBLIC_NAME is refused before any dial.
func TestPublicNameRefusedInRelay(t *testing.T) {
	env := plainEnv()
	env["RELAY_PUBLIC_NAME"] = "relay.example.com"
	cfg := loadEnv(t, env)
	var looked atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addrs := make(chan Addrs, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, cfg, &bytes.Buffer{}, Options{
			Ready:   func(a Addrs) { addrs <- a },
			Metrics: metrics.NewRegistry(),
			LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
				looked.Add(1)
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			},
		})
	}()
	a := <-addrs
	if looked.Load() == 0 {
		t.Fatal("the name was not looked up before serving")
	}
	for target, want := range map[string]int{"8.8.8.8:443": http.StatusForbidden} {
		if got := connectStatus(t, a.Main.String(), target); got != want {
			t.Errorf("CONNECT %s: %d, want %d", target, got, want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// With logging on, a startup error is logged once, not printed a second time.
func TestStartupErrorOnce(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	env := plainEnv()
	env["RELAY_LISTEN_ADDR"] = busy.Addr().String()
	for level, want := range map[string]int{"off": 1, "error": 1, "info": 1} {
		env["RELAY_LOG"] = level
		code, _, stderr := run(env)
		if code != ExitError || strings.Count(stderr, "RELAY_LISTEN_ADDR") != want {
			t.Errorf("RELAY_LOG=%s: exit %d, stderr %q", level, code, stderr)
		}
	}
}

func connectStatus(t *testing.T, relay, target string) int {
	t.Helper()
	c, err := net.Dial("tcp", relay)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func textLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }
