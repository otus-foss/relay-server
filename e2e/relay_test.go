package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/app"
	"github.com/otus-foss/relay-server/internal/client"
	"github.com/otus-foss/relay-server/internal/privacypass"
)

func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }

// allowLoopback lets tunnels reach the fake image host on 127.0.0.1.
var allowLoopback = map[string]string{"RELAY_ALLOW_CIDRS": "127.0.0.0/8"}

func with(base map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func TestPrivacyPass(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "privacypass"), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	// Directory, proof of work and one batch.
	toks, err := c.FetchTokens(ctx, 3)
	if err != nil {
		t.Fatalf("FetchTokens: %v", err)
	}
	if len(toks) != 3 {
		t.Fatalf("got %d tokens, want 3", len(toks))
	}
	if got := r.counter("relay_privacypass_tokens_issued_total", "", ""); got != 3 {
		t.Errorf("tokens issued = %d, want 3", got)
	}

	body, err := get(ctx, c, toks[0].AuthorizationValue(), "/small.png", up)
	if err != nil {
		t.Fatalf("GET through a tunnel: %v", err)
	}
	if !bytes.Equal(body, smallImage) {
		t.Fatalf("image through the tunnel differs: %d bytes, want %d", len(body), len(smallImage))
	}

	// A spent token is refused with a challenge, before any dial.
	before := up.conns.Load()
	res := r.rawConnect(t, upstreamTarget, toks[0].AuthorizationValue())
	if res.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("reused token: status %d, want 407", res.StatusCode)
	}
	chs := res.Header.Values("Proxy-Authenticate")
	if len(chs) == 0 || !strings.HasPrefix(chs[0], "PrivateToken challenge=") {
		t.Errorf("Proxy-Authenticate = %q, want PrivateToken challenges", chs)
	}
	if up.conns.Load() != before {
		t.Error("a refused token reached the image host")
	}
	if _, err := get(ctx, c, toks[0].AuthorizationValue(), "/small.png", up); statusOf(err) != http.StatusProxyAuthRequired {
		t.Fatalf("reused token through the client: %v, want 407", err)
	}

	// A fresh token still works, also for a large image.
	body, err = get(ctx, c, toks[1].AuthorizationValue(), "/large.png", up)
	if err != nil {
		t.Fatalf("second token: %v", err)
	}
	if !bytes.Equal(body, largeImage) {
		t.Fatalf("large image differs: %d bytes, want %d", len(body), len(largeImage))
	}
	// The reference client's Get works too.
	if res, err := c.Get(ctx, toks[2].AuthorizationValue(), "https://127.0.0.1/small.png", 1<<20); err != nil ||
		res.Status != http.StatusOK || res.Bytes != int64(len(smallImage)) {
		t.Fatalf("client.Get = %+v, %v", res, err)
	}
	if got := r.counter("relay_privacypass_tokens_redeemed_total", "", ""); got != 3 {
		t.Errorf("tokens redeemed = %d, want 3", got)
	}
	if got := r.refused("unauthorized"); got != 2 {
		t.Errorf("unauthorized refusals = %d, want 2", got)
	}

	// No token at all: 407 with the challenge.
	if res := r.rawConnect(t, upstreamTarget, ""); res.StatusCode != http.StatusProxyAuthRequired ||
		len(res.Header.Values("Proxy-Authenticate")) == 0 {
		t.Errorf("no token: %d %q", res.StatusCode, res.Header.Values("Proxy-Authenticate"))
	}
	// A static secret is no use on a privacypass-only relay.
	if _, err := get(ctx, c, client.BearerAuthorization(staticToken), "/small.png", up); statusOf(err) != http.StatusProxyAuthRequired {
		t.Errorf("bearer on a privacypass relay: %v, want 407", err)
	}

	// The key mirror lists the key the directory serves, and the command reads it while the
	// relay runs.
	var stdout, stderr bytes.Buffer
	code := app.Main(ctx, app.Env{Args: []string{"keys", "mirror"}, Environ: environ(r.env), Stdout: &stdout, Stderr: &stderr})
	if code != app.ExitOK {
		t.Fatalf("keys mirror: exit %d: %s", code, stderr.String())
	}
	var mirror, dir privacypass.Directory
	if err := json.Unmarshal(stdout.Bytes(), &mirror); err != nil {
		t.Fatalf("keys mirror output: %v\n%s", err, stdout.String())
	}
	_, dirBody := r.httpsGet(t, privacypass.DirectoryPath)
	if err := json.Unmarshal([]byte(dirBody), &dir); err != nil {
		t.Fatal(err)
	}
	for _, dk := range dir.TokenKeys {
		found := false
		for _, mk := range mirror.TokenKeys {
			found = found || mk.TokenKey == dk.TokenKey
		}
		if !found {
			t.Errorf("directory key %.16s… is not in the mirror", dk.TokenKey)
		}
	}
	if len(dir.TokenKeys) == 0 || len(mirror.TokenKeys) < len(dir.TokenKeys) {
		t.Errorf("directory has %d keys, mirror %d", len(dir.TokenKeys), len(mirror.TokenKeys))
	}
}

func TestStaticToken(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	for i := range 2 {
		body, err := get(ctx, c, client.BearerAuthorization(staticToken), "/small.png", up)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		if !bytes.Equal(body, smallImage) {
			t.Fatal("image differs")
		}
	}
	for _, authz := range []string{"", client.BearerAuthorization(staticToken + "x"), "Basic Zm9vOmJhcg=="} {
		res := r.rawConnect(t, upstreamTarget, authz)
		if res.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("authorization %q: status %d, want 407", authz, res.StatusCode)
		}
		if got := res.Header.Get("Proxy-Authenticate"); got != "Bearer" {
			t.Errorf("Proxy-Authenticate = %q, want Bearer", got)
		}
	}
	// Issuance endpoints do not exist without privacypass.
	if code, _ := r.httpsGet(t, privacypass.DirectoryPath); code != http.StatusNotFound {
		t.Errorf("directory on a static relay: %d, want 404", code)
	}
}

// TestDestinationRules runs the default destination rules (no allow list) with the dial port
// pointed at a listener on 127.0.0.1 and [::1]: no refused target may reach it.
func TestDestinationRules(t *testing.T) {
	t.Parallel()
	s := newSentinel(t)
	r := startRelay(t, map[string]string{"RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": staticToken}, s.port)
	authz := client.BearerAuthorization(staticToken)

	targets := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"10.0.0.1:443",
		"169.254.169.254:443",
		"localhost:443",
		"[::ffff:127.0.0.1]:443",
		"[64:ff9b::7f00:1]:443",
		"[fd00:ec2::254]:443",
		"0.0.0.0:443",
	}
	for _, target := range targets {
		res := r.rawConnect(t, target, authz)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s: status %d, want 403", target, res.StatusCode)
		}
	}
	if got := r.refused("forbidden_address"); got != uint64(len(targets)) {
		t.Errorf("forbidden_address refusals = %d, want %d", got, len(targets))
	}

	// Any port but 443 is refused before the token is looked at.
	for _, target := range []string{"example.com:8443", "127.0.0.1:80", "[::1]:22"} {
		if res := r.rawConnect(t, target, authz); res.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s: status %d, want 403", target, res.StatusCode)
		}
	}
	if got := r.refused("forbidden_port"); got != 3 {
		t.Errorf("forbidden_port refusals = %d, want 3", got)
	}
	if n := s.conns.Load(); n != 0 {
		t.Fatalf("%d connections reached the local listener", n)
	}
}

// TestCleanClose checks that tunnels of the reference client end as "done": client.Get waits for
// the relay's close_notify instead of leaving the image host's last bytes unread, which made
// the relay's half-close fail on a reset.
func TestCleanClose(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken), up.port)
	c := r.client(t, up)
	ctx := testContext(t)
	const n = 20
	for i := range n {
		res, err := c.Get(ctx, client.BearerAuthorization(staticToken), "https://127.0.0.1/small.png", 1<<20)
		if err != nil || res.Status != http.StatusOK || res.Bytes != int64(len(smallImage)) {
			t.Fatalf("Get %d: %+v, %v", i, res, err)
		}
	}
	waitFor(t, "every tunnel to close", func() bool { return r.closed("done")+r.closed("error") == n })
	if done := r.closed("done"); done != n {
		t.Errorf("%d of %d tunnels closed as done, %d as error", done, n, r.closed("error"))
	}
}

func TestTunnelNeedsTLS(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	tunnel, err := c.Tunnel(ctx, client.BearerAuthorization(staticToken), upstreamTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	_ = tunnel.SetDeadline(time.Now().Add(testTimeout))
	if _, err := io.WriteString(tunnel, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, tunnel); n != 0 {
		t.Fatalf("plain HTTP in a tunnel got %d bytes back (%v), want a close", n, err)
	}
	waitFor(t, "the not_tls close", func() bool { return r.closed("not_tls") == 1 })
}

func TestTunnelByteLimit(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_MAX_TUNNEL_BYTES", strconv.Itoa(64<<10)), up.port)
	c := r.client(t, up)
	ctx := testContext(t)
	authz := client.BearerAuthorization(staticToken)

	// Under the limit: fine.
	if body, err := get(ctx, c, authz, "/small.png", up); err != nil || !bytes.Equal(body, smallImage) {
		t.Fatalf("small image under the byte limit: %d bytes, %v", len(body), err)
	}
	// Over it: cut.
	body, err := get(ctx, c, authz, "/large.png", up)
	if err == nil || len(body) >= len(largeImage) {
		t.Fatalf("large image over the byte limit: %d bytes, err %v; want a cut", len(body), err)
	}
	waitFor(t, "the byte_limit close", func() bool { return r.closed("byte_limit") == 1 })
}

// TestTunnelIdle and TestTunnelLifetime use a relay each, so one test's tunnels never count in
// the other's close reasons.
func TestTunnelIdle(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_IDLE_TIMEOUT", "300ms"), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	tunnel, err := c.Tunnel(ctx, client.BearerAuthorization(staticToken), upstreamTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	_ = tunnel.SetDeadline(time.Now().Add(testTimeout))
	tc, err := innerTLS(ctx, tunnel, up)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the idle close", func() bool { return r.closed("idle") == 1 })
	if _, err := getOver(ctx, tc, "/small.png"); err == nil {
		t.Fatal("request on an idle tunnel worked, want a closed tunnel")
	}
}

func TestTunnelLifetime(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_TUNNEL_LIFETIME", "1500ms"), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	// /slow keeps bytes moving, so only the lifetime ends the tunnel.
	start := time.Now()
	body, err := get(ctx, c, client.BearerAuthorization(staticToken), "/slow", up)
	if err == nil {
		t.Fatalf("slow download finished (%d bytes), want a cut", len(body))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("tunnel lived %v, want about 1.5s", d)
	}
	waitFor(t, "the lifetime close", func() bool { return r.closed("lifetime") == 1 })
}

// TestOperatorRulesWin checks, through app.Run, that RELAY_SELF_ADDRS and RELAY_DENY_CIDRS refuse
// addresses RELAY_ALLOW_CIDRS opens, without a connection.
func TestOperatorRulesWin(t *testing.T) {
	t.Parallel()
	s := newSentinel(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_SELF_ADDRS", "127.0.0.2", "RELAY_DENY_CIDRS", "127.0.0.3/32"), s.port)
	authz := client.BearerAuthorization(staticToken)
	for _, target := range []string{"127.0.0.2:443", "127.0.0.3:443"} {
		if res := r.rawConnect(t, target, authz); res.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s: status %d, want 403", target, res.StatusCode)
		}
	}
	if got := r.refused("forbidden_address"); got != 2 {
		t.Errorf("forbidden_address refusals = %d, want 2", got)
	}
	if n := s.conns.Load(); n != 0 {
		t.Fatalf("%d connections reached the local listener", n)
	}
	// The allow list itself still works.
	if res := r.rawConnect(t, "127.0.0.1:443", authz); res.StatusCode != http.StatusOK {
		t.Errorf("CONNECT to an allowed address: status %d, want 200", res.StatusCode)
	}
	waitFor(t, "the allowed connection", func() bool { return s.conns.Load() == 1 })
}

// TestUnreachableUpstream checks the 502 for a destination that refuses the connection.
func TestUnreachableUpstream(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portOf(t, l.Addr())
	_ = l.Close() // nothing listens there any more
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken), port)
	if res := r.rawConnect(t, upstreamTarget, client.BearerAuthorization(staticToken)); res.StatusCode != http.StatusBadGateway {
		t.Fatalf("CONNECT to a closed port: status %d, want 502", res.StatusCode)
	}
	if got := r.refused("unreachable"); got != 1 {
		t.Errorf("unreachable refusals = %d, want 1", got)
	}
}

// TestShutdownWithOpenTunnel checks that a tunnel still open at shutdown is closed when
// RELAY_SHUTDOWN_TIMEOUT runs out, and that Run then returns.
func TestShutdownWithOpenTunnel(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_SHUTDOWN_TIMEOUT", "1s"), up.port)
	c := r.client(t, up)
	ctx := testContext(t)

	tunnel, err := c.Tunnel(ctx, client.BearerAuthorization(staticToken), upstreamTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	_ = tunnel.SetDeadline(time.Now().Add(testTimeout))
	tc, err := innerTLS(ctx, tunnel, up)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	r.stop()
	if d := time.Since(start); d < 900*time.Millisecond || d > 5*time.Second {
		t.Errorf("shutdown with an open tunnel took %v, want about the 1s timeout", d)
	}
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Error("the tunnel is still open after shutdown")
	}
}

func TestPerClientTunnelLimit(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	r := startRelay(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_MAX_TUNNELS_PER_CLIENT", "2"), up.port)
	c := r.client(t, up)
	ctx := testContext(t)
	authz := client.BearerAuthorization(staticToken)

	var open []net.Conn
	for range 2 {
		tunnel, err := c.Tunnel(ctx, authz, upstreamTarget)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, tunnel)
	}
	res := r.rawConnect(t, upstreamTarget, authz)
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third tunnel: status %d, want 429", res.StatusCode)
	}
	if res.Header.Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	// Closing a tunnel frees its slot.
	_ = open[0].Close()
	waitFor(t, "a free tunnel slot", func() bool {
		body, err := get(ctx, c, authz, "/small.png", up)
		return err == nil && bytes.Equal(body, smallImage)
	})
	_ = open[1].Close()
}

// proxyHeader is a PROXY protocol v2 header for a TCP connection over IPv4 from src.
func proxyHeader(src netip.AddrPort) []byte {
	b := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0, 12}
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, 203, 0, 113, 1)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, 443)
}

// TestProxyProtocol runs the relay behind a TLS router on loopback: the tunnel limit counts the
// clients the headers name, not the router.
func TestProxyProtocol(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	ml, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := startRelayWith(t, with(allowLoopback, "RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", staticToken,
		"RELAY_MAX_TUNNELS_PER_CLIENT", "1", "RELAY_PROXY_PROTOCOL_FROM", "127.0.0.1"),
		app.Options{DialPort: up.port, MetricsListener: ml})
	authz := client.BearerAuthorization(staticToken)
	alice := proxyHeader(netip.MustParseAddrPort("198.51.100.7:50000"))
	bob := proxyHeader(netip.MustParseAddrPort("198.51.100.8:50000"))

	if res := r.rawConnectAfter(t, alice, upstreamTarget, authz); res.StatusCode != http.StatusOK {
		t.Fatalf("first tunnel of one client: status %d, want 200", res.StatusCode)
	}
	if res := r.rawConnectAfter(t, alice, upstreamTarget, authz); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second tunnel of one client: status %d, want 429", res.StatusCode)
	}
	if res := r.rawConnectAfter(t, bob, upstreamTarget, authz); res.StatusCode != http.StatusOK {
		t.Fatalf("tunnel of another client: status %d, want 200", res.StatusCode)
	}

	// The router itself must send a header: without one the relay closes the connection.
	conn, err := tls.Dial("tcp", r.addr, &tls.Config{RootCAs: r.pool, ServerName: relayName, MinVersion: tls.VersionTLS12})
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS without a header from a trusted peer succeeded")
	}
	// It is counted as a missing header, not as a client failing TLS.
	hc := &http.Client{Timeout: testTimeout}
	waitFor(t, "the missing header counted", func() bool {
		_, text := fetchText(t, hc, "http://"+r.metricsAddr+app.MetricsPath)
		return strings.Contains(text, "relay_proxy_header_failures_total 1") &&
			strings.Contains(text, "relay_tls_handshake_failures_total 0")
	})
}

func TestHealthAndMetrics(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	ml, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := startRelayWith(t, with(allowLoopback, "RELAY_AUTH", "privacypass,static", "RELAY_STATIC_TOKENS", staticToken),
		app.Options{DialPort: up.port, MetricsListener: ml})
	c := r.client(t, up)
	ctx := testContext(t)

	if code, body := r.httpsGet(t, app.HealthPath); code != http.StatusOK || body != "ok\n" {
		t.Fatalf("/healthz: %d %q", code, body)
	}
	if code, _ := r.httpsGet(t, "/nope"); code != http.StatusNotFound {
		t.Errorf("/nope: %d, want 404", code)
	}

	// Some traffic for the counters.
	toks, err := c.FetchTokens(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = get(ctx, c, toks[0].AuthorizationValue(), "/small.png", up); err != nil {
		t.Fatal(err)
	}
	if _, err := get(ctx, c, client.BearerAuthorization(staticToken), "/small.png", up); err != nil {
		t.Fatal(err)
	}
	_ = r.rawConnect(t, "10.0.0.1:443", client.BearerAuthorization(staticToken))
	_ = r.rawConnect(t, "example.com:8443", "")
	waitFor(t, "two closed tunnels", func() bool {
		var n uint64
		for _, reason := range []string{"done", "error", "byte_limit", "idle", "lifetime", "not_tls", "shutdown"} {
			n += r.closed(reason)
		}
		return n == 2
	})

	hc := &http.Client{Timeout: testTimeout}
	code, text := fetchText(t, hc, "http://"+r.metricsAddr+app.MetricsPath)
	if code != http.StatusOK {
		t.Fatalf("/metrics: %d", code)
	}
	for _, want := range []string{
		"relay_tunnels_opened_total 2",
		`relay_tunnels_closed_total{reason="done"}`,
		`relay_requests_refused_total{reason="forbidden_address"} 1`,
		`relay_requests_refused_total{reason="forbidden_port"} 1`,
		"relay_privacypass_tokens_issued_total 1",
		"relay_privacypass_tokens_redeemed_total 1",
		`relay_tunnel_bytes_total{direction="upstream_to_client"}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	for _, bad := range []string{"127.0.0.1", "::1", "10.0.0.1", "example.com", relayName, staticToken} {
		if strings.Contains(text, bad) {
			t.Errorf("metrics contain %q", bad)
		}
	}
	// The Bearer requests went to the static mode only.
	if strings.Contains(text, "relay_privacypass_refused_total{") {
		t.Errorf("Bearer requests counted as Privacy Pass refusals:\n%s", text)
	}
	// The metrics listener serves nothing else.
	for _, path := range []string{"/", app.HealthPath, privacypass.DirectoryPath, "/debug/pprof/"} {
		if code, _ := fetchText(t, hc, "http://"+r.metricsAddr+path); code != http.StatusNotFound {
			t.Errorf("metrics listener %s: %d, want 404", path, code)
		}
	}
}

// TestHealthcheckCommand runs `otus-relay healthcheck` in-process against running relays, TLS
// and plain, and against a stopped one.
func TestHealthcheckCommand(t *testing.T) {
	t.Parallel()
	healthcheck := func(env map[string]string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := app.Main(context.Background(), app.Env{Args: []string{"healthcheck"}, Environ: environ(env), Stdout: &stdout, Stderr: &stderr})
		return code, stderr.String()
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"tls", map[string]string{"RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": staticToken}},
		{"tls behind a router on loopback", map[string]string{
			"RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": staticToken, "RELAY_PROXY_PROTOCOL_FROM": "127.0.0.0/8",
		}},
		{"plaintext", map[string]string{
			"RELAY_AUTH": "none", "RELAY_ALLOW_UNAUTHENTICATED": "true", "RELAY_UNSAFE_PLAINTEXT": "true",
			"RELAY_TLS_CERT_FILE": "", "RELAY_TLS_KEY_FILE": "", "RELAY_LOG": "off",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := startRelay(t, tc.env, 0)
			env := with(r.env, "RELAY_LISTEN_ADDR", r.addr)
			if code, stderr := healthcheck(env); code != app.ExitOK {
				t.Fatalf("healthcheck of a running relay: exit %d: %s", code, stderr)
			}
			r.stop()
			if code, _ := healthcheck(env); code != app.ExitError {
				t.Fatalf("healthcheck of a stopped relay: exit %d, want %d", code, app.ExitError)
			}
		})
	}
}
