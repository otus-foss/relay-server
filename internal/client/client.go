// Package client is a reference client for the relay protocol (docs/protocol.md): it fetches
// Privacy Pass tokens from a relay and opens tunnels through it. The end-to-end tests and
// cmd/relay-client use it; the Otus Mail app has its own implementation.
//
// It follows the transport rules of the protocol: TLS session resumption is off, and every
// issuance request and every tunnel uses its own TLS connection. It refuses a directory with more
// than three keys or with issuance URIs that are not paths on the relay. It skips the rest of the
// app's client rules: it does not remember the keys it has seen, does not check the key mirror
// (RELAY_KEY_MIRROR), keeps no token pool and does not randomize when it fetches tokens. Do not
// use it where key consistency matters.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/otus-foss/relay-server/internal/privacypass"
)

// Config configures a Client.
type Config struct {
	// RelayAddr is the relay's host:port to dial.
	RelayAddr string
	// RelayName is the relay's public name: the TLS server name, the Host of issuance requests,
	// and the issuer name of its tokens.
	RelayName string
	// RootCAs verifies the relay's certificate. Nil means the system roots.
	RootCAs *x509.CertPool
	// InsecureSkipVerify skips verification of the relay's certificate. Tests only.
	InsecureSkipVerify bool
	// TargetTLS is the base TLS config for the TLS session inside a tunnel (Get). Nil means
	// the system roots; ServerName is always set to the URL host.
	TargetTLS *tls.Config
	// Dialer dials the relay. Nil means a net.Dialer with a 10 second timeout.
	Dialer *net.Dialer
	// Random is the source of nonces and blinding factors. Nil means crypto/rand.Reader.
	Random io.Reader
	// Now returns the current time, for choosing a key. Nil means time.Now.
	Now func() time.Time
}

// Client talks to one relay.
type Client struct {
	cfg  Config
	http *http.Client
}

// maxResponse bounds issuance response bodies: a full batch of 253 signatures fits.
const maxResponse = 128 << 10

// New returns a Client.
func New(cfg Config) (*Client, error) {
	if cfg.RelayAddr == "" || cfg.RelayName == "" {
		return nil, errors.New("client: relay address and name are required")
	}
	if cfg.Dialer == nil {
		cfg.Dialer = &net.Dialer{Timeout: 10 * time.Second}
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg}
	c.http = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return cfg.Dialer.DialContext(ctx, "tcp", cfg.RelayAddr)
			},
			TLSClientConfig:   c.relayTLS(),
			DisableKeepAlives: true, // one request per connection
			TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Minute,
	}
	return c, nil
}

// relayTLS returns the TLS config for connections to the relay: no session resumption, HTTP/1.1.
func (c *Client) relayTLS() *tls.Config {
	return &tls.Config{
		ServerName:             c.cfg.RelayName,
		RootCAs:                c.cfg.RootCAs,
		InsecureSkipVerify:     c.cfg.InsecureSkipVerify, //nolint:gosec // opt-in for tests with self-signed relays
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
	}
}

// StatusError is a relay response other than the expected status.
type StatusError struct {
	Code       int
	RetryAfter string
}

func (e *StatusError) Error() string { return "client: relay answered " + strconv.Itoa(e.Code) }

// relayURL returns https://<RelayName><path> for a fixed endpoint path.
func (c *Client) relayURL(path string) string { return "https://" + c.cfg.RelayName + path }

// do sends one request to u, which must be on the relay (relayURL or resolveRelayURI).
func (c *Client) do(ctx context.Context, method, u, ctype string, body []byte, hdr http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body = http.NoBody
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, &StatusError{Code: res.StatusCode, RetryAfter: res.Header.Get("Retry-After")}
	}
	return b, nil
}

// Directory fetches the issuer directory and returns it with the key to use now: the first key in
// the list whose not-before has passed (RFC 9578 section 4). It refuses a directory with more than
// three keys. In the returned directory, IssuerRequestURI and BatchRequestURI (when not empty) are
// absolute https URLs on the relay, resolved against the directory's URL.
func (c *Client) Directory(ctx context.Context) (*privacypass.Directory, *privacypass.IssuerKey, error) {
	dirURL := c.relayURL(privacypass.DirectoryPath)
	b, err := c.do(ctx, http.MethodGet, dirURL, "", nil, nil)
	if err != nil {
		return nil, nil, err
	}
	var d privacypass.Directory
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, nil, fmt.Errorf("client: directory: %w", err)
	}
	if len(d.TokenKeys) > privacypass.MaxPublished {
		return nil, nil, errors.New("client: directory lists more than 3 keys")
	}
	// Issuance must go to the relay itself. An empty otus-batch-request-uri means the relay has
	// no batch endpoint.
	errURI := errors.New("client: directory request URIs must be paths on the relay")
	if d.IssuerRequestURI, err = resolveRelayURI(dirURL, d.IssuerRequestURI); err != nil {
		return nil, nil, errURI
	}
	if d.BatchRequestURI != "" {
		if d.BatchRequestURI, err = resolveRelayURI(dirURL, d.BatchRequestURI); err != nil {
			return nil, nil, errURI
		}
	}
	now := c.cfg.Now().Unix()
	for _, k := range d.TokenKeys {
		if k.TokenType != int(privacypass.TokenType) || k.NotBefore > now {
			continue
		}
		ik, err := privacypass.ParseIssuerKey(k.TokenKey, k.NotBefore)
		if err != nil {
			return nil, nil, fmt.Errorf("client: directory key: %w", err)
		}
		return &d, ik, nil
	}
	return nil, nil, errors.New("client: directory has no usable key")
}

// resolveRelayURI resolves an issuance URI from the directory against the directory's URL base
// (https://<relay>/.well-known/private-token-issuer-directory) and returns the absolute URL. The
// URI must be an absolute path (one leading "/"), and the result must have the same scheme and
// host as base and no user info, so issuance never goes anywhere but the relay.
func resolveRelayURI(base, ref string) (string, error) {
	if !strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "//") {
		return "", errors.New("not an absolute path")
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	u := b.ResolveReference(r)
	if u.Scheme != b.Scheme || u.Host != b.Host || u.User != nil || u.Opaque != "" {
		return "", errors.New("not on the relay")
	}
	u.Fragment = ""
	return u.String(), nil
}

// cancelOnDone makes I/O on conn fail as soon as ctx ends, also when ctx has no deadline: it sets
// a deadline in the past. The returned stop function stops that and reports false when it already
// happened, in which case the caller must treat ctx as done.
func cancelOnDone(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
}

// powHeader fetches a proof-of-work challenge and solves it. It returns nil when proof of work is
// off.
func (c *Client) powHeader(ctx context.Context) (http.Header, error) {
	b, err := c.do(ctx, http.MethodGet, c.relayURL(privacypass.PoWPath), "", nil, nil)
	if err != nil {
		return nil, err
	}
	var pc privacypass.PoWChallenge
	if err := json.Unmarshal(b, &pc); err != nil {
		return nil, fmt.Errorf("client: pow challenge: %w", err)
	}
	if pc.Bits == 0 {
		return nil, nil
	}
	if pc.Bits < 0 || pc.Bits > privacypass.MaxPoWBits {
		return nil, errors.New("client: pow difficulty out of range")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pc.Challenge)
	if err != nil || len(raw) != privacypass.PoWChallengeSize {
		return nil, errors.New("client: malformed pow challenge")
	}
	var start [8]byte
	if _, err := io.ReadFull(c.cfg.Random, start[:]); err != nil {
		return nil, err
	}
	sol, err := privacypass.SolvePoW(ctx, raw, pc.Bits, binary.BigEndian.Uint64(start[:]))
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(privacypass.PoWHeader, pc.Challenge+"."+base64.RawURLEncoding.EncodeToString(sol))
	return h, nil
}

// FetchTokens fetches the directory and then n tokens in batches of at most otus-batch-max, each
// batch with its own proof of work and its own connection. The tokens are finalized and verified.
func (c *Client) FetchTokens(ctx context.Context, n int) ([]*privacypass.Token, error) {
	if n < 1 {
		return nil, errors.New("client: n must be positive")
	}
	d, key, err := c.Directory(ctx)
	if err != nil {
		return nil, err
	}
	batchMax := d.BatchMax
	if d.BatchRequestURI == "" || batchMax < 1 {
		batchMax = 1
	}
	batchMax = min(batchMax, privacypass.MaxBatchLimit)
	challenge := privacypass.TokenChallenge(c.cfg.RelayName)
	var out []*privacypass.Token
	for len(out) < n {
		m := min(n-len(out), batchMax)
		toks, err := c.fetchBatch(ctx, d, key, challenge, m)
		if err != nil {
			return out, err
		}
		out = append(out, toks...)
	}
	return out, nil
}

func (c *Client) fetchBatch(ctx context.Context, d *privacypass.Directory, key *privacypass.IssuerKey,
	challenge []byte, m int,
) ([]*privacypass.Token, error) {
	reqs := make([]*privacypass.TokenRequest, m)
	pending := make([]*privacypass.Pending, m)
	for j := range reqs {
		r, p, err := privacypass.NewTokenRequest(key, challenge, c.cfg.Random)
		if err != nil {
			return nil, err
		}
		reqs[j], pending[j] = r, p
	}
	hdr, err := c.powHeader(ctx)
	if err != nil {
		return nil, err
	}
	var body []byte
	if m == 1 && d.BatchRequestURI == "" {
		body, err = c.do(ctx, http.MethodPost, d.IssuerRequestURI, privacypass.MediaTokenRequest, reqs[0].Marshal(), hdr)
	} else {
		body, err = c.do(ctx, http.MethodPost, d.BatchRequestURI, privacypass.MediaBatchRequest,
			privacypass.MarshalBatchRequest(reqs), hdr)
	}
	if err != nil {
		return nil, err
	}
	if len(body) != m*privacypass.TokenResponseSize {
		return nil, errors.New("client: issuance response has the wrong size")
	}
	toks := make([]*privacypass.Token, m)
	for j, p := range pending {
		t, err := p.Finalize(body[j*privacypass.Nk : (j+1)*privacypass.Nk])
		if err != nil {
			return nil, fmt.Errorf("client: finalize: %w", err)
		}
		toks[j] = t
	}
	return toks, nil
}

// BearerAuthorization returns the Proxy-Authorization value for a static secret.
func BearerAuthorization(secret string) string { return "Bearer " + secret }

// Tunnel opens a new TLS connection to the relay and asks it for a tunnel to target (host:443)
// with the Proxy-Authorization value authorization (a token's AuthorizationValue, or
// BearerAuthorization, or "" for none). After a 200 the returned connection is the tunnel. Any
// other status is a *StatusError.
func (c *Client) Tunnel(ctx context.Context, authorization, target string) (_ net.Conn, err error) {
	raw, err := c.cfg.Dialer.DialContext(ctx, "tcp", c.cfg.RelayAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Close()
			// A deadline set by cancelOnDone shows up as a timeout; report why.
			if ctx.Err() != nil {
				err = context.Cause(ctx)
			}
		}
	}()
	if dl, has := ctx.Deadline(); has {
		_ = raw.SetDeadline(dl)
	}
	stop := cancelOnDone(ctx, raw)
	conn := tls.Client(raw, c.relayTLS())
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
	if authorization != "" {
		b.WriteString("Proxy-Authorization: " + authorization + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, &StatusError{Code: res.StatusCode, RetryAfter: res.Header.Get("Retry-After")}
	}
	if !stop() {
		// ctx ended just now and the deadline may already be in the past.
		return nil, context.Cause(ctx)
	}
	_ = raw.SetDeadline(time.Time{})
	ok = true
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// CloseWrite sends close_notify on the TLS connection to the relay.
func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Limits of closeTunnel.
const (
	closeLinger   = 2 * time.Second
	closeDrainMax = 64 << 10
)

// closeTunnel ends a tunnel the way the relay counts as a normal close
// (relay_tunnels_closed_total{reason="done"}): close_notify to the relay, then read until the
// relay closes its side, which it does once the destination has closed. Closing the socket at
// once instead leaves the destination's last bytes (its close_notify) unread, this machine
// answers them with a TCP reset, and the relay's own half-close fails, so it counts an error.
// The caller still closes the tunnel. With ctx done already it does nothing: the caller gave up.
func closeTunnel(ctx context.Context, tunnel net.Conn) {
	if ctx.Err() != nil {
		return
	}
	cw, ok := tunnel.(interface{ CloseWrite() error })
	if !ok || cw.CloseWrite() != nil {
		return
	}
	dl := time.Now().Add(closeLinger)
	if d, has := ctx.Deadline(); has && d.Before(dl) {
		dl = d
	}
	_ = tunnel.SetReadDeadline(dl)
	_, _ = io.Copy(io.Discard, io.LimitReader(tunnel, closeDrainMax))
}

// Result is the outcome of Get.
type Result struct {
	Status int
	Bytes  int64
}

// Get opens a tunnel to the host of rawURL (https, port 443), runs TLS with that host inside
// the tunnel, and fetches rawURL with one GET. It reads at most maxBody bytes of the body.
func (c *Client) Get(ctx context.Context, authorization, rawURL string, maxBody int64) (_ *Result, err error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("client: need an https URL")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	tunnel, err := c.Tunnel(ctx, authorization, net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, err
	}
	defer func() { _ = tunnel.Close() }()
	if dl, has := ctx.Deadline(); has {
		_ = tunnel.SetDeadline(dl)
	}
	stop := cancelOnDone(ctx, tunnel)
	defer func() {
		stop()
		if err != nil && ctx.Err() != nil {
			err = context.Cause(ctx)
		}
	}()
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.cfg.TargetTLS != nil {
		tcfg = c.cfg.TargetTLS.Clone()
	}
	tcfg.ServerName = u.Hostname()
	tcfg.NextProtos = []string{"http/1.1"}
	inner := tls.Client(tunnel, tcfg)
	if err := inner.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Close = true
	if err := req.Write(inner); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(inner), req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, maxBody))
	if err != nil {
		return nil, err
	}
	closeTunnel(ctx, tunnel)
	return &Result{Status: res.StatusCode, Bytes: n}, nil
}
