// Package proxy is the relay's front end: it accepts connections, reads one request head, and
// either opens a CONNECT tunnel or hands a plain HTTP request to a handler. See docs/protocol.md.
//
// Privacy: nothing here logs, or puts into an error or panic message, a client address, a
// destination host or a credential. Logs carry fixed messages only; metrics carry fixed labels.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/clientkey"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/netguard"
	"github.com/otus-foss/relay-server/internal/proxyproto"
)

// ErrServerClosed is returned by Serve after Shutdown or Close.
var ErrServerClosed = errors.New("proxy: server closed")

// Defaults from docs/protocol.md, plus a few the protocol leaves open.
const (
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultHeadTimeout      = 10 * time.Second
	DefaultWriteTimeout     = 10 * time.Second
	DefaultMaxHeadBytes     = 8 << 10
	DefaultMaxBodyBytes     = 64 << 10
	DefaultMaxResponseBytes = 1 << 20
	DefaultTunnelMaxBytes   = 16 << 20
	DefaultTunnelLifetime   = 60 * time.Second
	DefaultTunnelIdle       = 15 * time.Second
	DefaultPerClientTunnels = 16
	DefaultMaxDials         = 256
	DefaultMaxTunnels       = 4096
	DefaultMaxConns         = 4 * DefaultMaxTunnels
	DefaultPerClientConns   = 4 * DefaultPerClientTunnels
	DefaultPerClientDials   = 4
	DefaultRetryAfter       = time.Second
	// lingerTimeout is how long an error response waits for the client to close, so that
	// closing with unread input does not reset the connection before the client reads the
	// response.
	lingerTimeout = 500 * time.Millisecond
)

// TunnelPort is the only port a CONNECT target may name.
const TunnelPort = 443

// Dialer opens the upstream connection of a tunnel. host is a DNS name or an IP literal without
// brackets; the dialer picks the port. *netguard.Dialer implements it. Errors that match
// netguard.ErrForbidden answer 403, netguard.ErrTimeout 504, anything else 502.
type Dialer interface {
	Dial(ctx context.Context, host string) (net.Conn, error)
}

// Config configures a Server. Zero durations and limits take the defaults above.
type Config struct {
	// Auth checks Proxy-Authorization. Required.
	Auth auth.Authenticator
	// Dialer opens upstream connections. Required.
	Dialer Dialer
	// Handler serves requests that are not CONNECT (issuance, /healthz). Nil answers them 400.
	// Each request gets its own connection: the body is read in full first (at most
	// MaxBodyBytes, Content-Length required for POST, PUT and PATCH, no chunked bodies), the
	// response is buffered (at most MaxResponseBytes) and sent with Connection: close.
	// r.RemoteAddr is the client's address; r.TLS is set on TLS connections.
	Handler http.Handler
	// Logger gets fixed messages only. Nil discards.
	Logger *slog.Logger
	// Metrics registry. Nil uses metrics.Default.
	Metrics *metrics.Registry
	// Keyer turns client addresses into limit keys. Nil makes a new one.
	Keyer *clientkey.Keyer

	HandshakeTimeout time.Duration
	// HeadTimeout is how long after the TLS handshake the request head (and an HTTP request's
	// body) may take.
	HeadTimeout      time.Duration
	WriteTimeout     time.Duration
	MaxHeadBytes     int
	MaxBodyBytes     int64
	MaxResponseBytes int

	// TunnelMaxBytes counts both directions together.
	TunnelMaxBytes int64
	TunnelLifetime time.Duration
	// TunnelIdle closes a tunnel when no byte moved in either direction for this long.
	TunnelIdle time.Duration
	// PerClientTunnels is the most tunnels one client (IPv4 address or IPv6 /56) may have
	// open or being opened. Over it: 429.
	//
	// The per-client limits key on the client's IP address. Connections whose remote address is
	// not an IP address (only possible with a non-TCP listener, which tests use) all share one
	// key.
	PerClientTunnels int
	// PerClientDials is the most authentications, DNS lookups and dials one client may have in
	// progress at once, so a client aiming at a host that never answers cannot hold many dial
	// slots for the whole dial timeout. Over it: 429.
	PerClientDials int
	// MaxDials is the most authentications, DNS lookups and dials in progress at once.
	MaxDials int
	// MaxTunnels is the most tunnels open or being opened at once.
	MaxTunnels int
	// MaxConns is the most connections the server holds at once, in any state. Further
	// connections are closed right after accept. Default: the larger of DefaultMaxConns and
	// 4 × MaxTunnels.
	MaxConns int
	// PerClientConns is the most connections one client (IPv4 address or IPv6 /56) holds at
	// once, in any state, so one client cannot fill MaxConns with idle handshakes. Default: the
	// larger of DefaultPerClientConns and 4 × PerClientTunnels.
	PerClientConns int
	// RetryAfter is sent with 429, rounded up to whole seconds.
	RetryAfter time.Duration
}

func (c *Config) setDefaults() {
	setDur := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	setInt := func(n *int, v int) {
		if *n <= 0 {
			*n = v
		}
	}
	setDur(&c.HandshakeTimeout, DefaultHandshakeTimeout)
	setDur(&c.HeadTimeout, DefaultHeadTimeout)
	setDur(&c.WriteTimeout, DefaultWriteTimeout)
	setDur(&c.TunnelLifetime, DefaultTunnelLifetime)
	setDur(&c.TunnelIdle, DefaultTunnelIdle)
	setDur(&c.RetryAfter, DefaultRetryAfter)
	setInt(&c.MaxHeadBytes, DefaultMaxHeadBytes)
	setInt(&c.MaxResponseBytes, DefaultMaxResponseBytes)
	setInt(&c.PerClientTunnels, DefaultPerClientTunnels)
	setInt(&c.PerClientDials, DefaultPerClientDials)
	setInt(&c.MaxDials, DefaultMaxDials)
	setInt(&c.MaxTunnels, DefaultMaxTunnels)
	// Derived from the tunnel limits, so raising those alone is not silently capped here.
	setInt(&c.MaxConns, max(DefaultMaxConns, 4*c.MaxTunnels))
	setInt(&c.PerClientConns, max(DefaultPerClientConns, 4*c.PerClientTunnels))
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.TunnelMaxBytes <= 0 {
		c.TunnelMaxBytes = DefaultTunnelMaxBytes
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.Metrics == nil {
		c.Metrics = metrics.Default
	}
	if c.Keyer == nil {
		c.Keyer = clientkey.New()
	}
}

// Server is a relay front end. Create it with New.
type Server struct {
	cfg       Config
	m         *counters
	perClient clientLimiter
	dialsPer  clientLimiter
	connsPer  clientLimiter
	tunnels   gate
	dials     gate

	// ctx is cancelled when Shutdown gives up waiting, or by Close.
	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	closing   bool
	listeners map[net.Listener]struct{}
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
}

// New returns a Server for cfg.
func New(cfg Config) (*Server, error) {
	if cfg.Auth == nil {
		return nil, errors.New("proxy: Config.Auth is required")
	}
	if cfg.Dialer == nil {
		return nil, errors.New("proxy: Config.Dialer is required")
	}
	cfg.setDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:       cfg,
		m:         newCounters(cfg.Metrics),
		perClient: clientLimiter{max: cfg.PerClientTunnels, n: map[clientkey.Key]int{}},
		dialsPer:  clientLimiter{max: cfg.PerClientDials, n: map[clientkey.Key]int{}},
		connsPer:  clientLimiter{max: cfg.PerClientConns, n: map[clientkey.Key]int{}},
		tunnels:   gate{max: int64(cfg.MaxTunnels)},
		dials:     gate{max: int64(cfg.MaxDials)},
		ctx:       ctx,
		cancel:    cancel,
		listeners: map[net.Listener]struct{}{},
		conns:     map[net.Conn]struct{}{},
	}, nil
}

// Serve accepts connections on l until Shutdown or Close. Connections from a listener made with
// tls.NewListener (see TLSConfig) are TLS; any other listener is plain, for tests and local
// development only. Serve may run on several listeners at once. It returns ErrServerClosed after
// Shutdown or Close, or the listener's error.
func (s *Server) Serve(l net.Listener) error {
	if !s.trackListener(l, true) {
		return ErrServerClosed
	}
	defer s.trackListener(l, false)
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if s.isClosing() {
				return ErrServerClosed
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Running out of file descriptors and similar: back off and keep going.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.cfg.Logger.Error("relay: accept failed, retrying")
			time.Sleep(delay)
			continue
		}
		delay = 0
		if err := s.trackConn(c); err != nil {
			if errors.Is(err, errConnLimit) {
				s.m.connsRefused.Inc()
			}
			_ = c.Close()
			continue
		}
		go s.serveConn(c)
	}
}

// Shutdown stops accepting connections, lets open connections and tunnels finish until ctx is
// done, then closes the rest. It returns ctx's error if it had to close connections.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	for l := range s.listeners {
		_ = l.Close()
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		s.cancel()
		return nil
	case <-ctx.Done():
	}
	s.cancel()
	s.mu.Lock()
	for c := range s.conns {
		hardClose(c)
	}
	s.mu.Unlock()
	<-done
	return ctx.Err()
}

// Close closes every listener and connection at once.
func (s *Server) Close() error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = s.Shutdown(ctx)
	return nil
}

func (s *Server) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

func (s *Server) trackListener(l net.Listener, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !add {
		delete(s.listeners, l)
		return true
	}
	if s.closing {
		return false
	}
	s.listeners[l] = struct{}{}
	return true
}

// errConnLimit means a connection was refused at accept because of MaxConns.
var errConnLimit = errors.New("proxy: connection limit")

// trackConn registers c and adds it to the wait group, under the same lock Shutdown uses to set
// closing, so no Add can race with Shutdown's Wait. It returns errConnLimit when MaxConns is full
// and ErrServerClosed when the server is closing. PerClientConns is checked later, in serveConn.
func (s *Server) trackConn(c net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closing:
		return ErrServerClosed
	case len(s.conns) >= s.cfg.MaxConns:
		return errConnLimit
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return nil
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// recoverPanic stops a panic from taking down the relay. It logs a fixed message only: the panic
// value could hold request data.
func (s *Server) recoverPanic() {
	if r := recover(); r != nil {
		s.m.panics.Inc()
		s.cfg.Logger.Error("relay: recovered from a panic in a connection")
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer s.wg.Done()
	defer s.untrackConn(c)
	defer func() { _ = c.Close() }()
	defer s.recoverPanic()
	// The client is counted here and not in the accept loop: behind a PROXY protocol listener,
	// RemoteAddr waits for the header, and one slow peer must not hold up every other.
	key := s.clientKey(c)
	if !s.connsPer.acquire(key) {
		s.m.connsRefused.Inc()
		return
	}
	defer s.connsPer.release(key)
	s.m.conns.Inc()

	if tc, ok := c.(*tls.Conn); ok {
		_ = c.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
		ctx, cancel := context.WithTimeout(s.ctx, s.cfg.HandshakeTimeout)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			// Counted apart, so a router that stopped sending headers, or a trusted address that
			// no longer matches, shows as such and not as clients failing TLS.
			if errors.Is(err, proxyproto.ErrHeader) {
				s.m.proxyHeaderFails.Inc()
			} else {
				s.m.handshakeFailures.Inc()
			}
			return
		}
		if tc.ConnectionState().NegotiatedProtocol == ACMEProtocol {
			// An ACME TLS-ALPN-01 validation: the handshake was the whole point.
			return
		}
		_ = c.SetDeadline(time.Time{})
	}

	_ = c.SetReadDeadline(time.Now().Add(s.cfg.HeadTimeout))
	head, rest, err := readHead(c, s.cfg.MaxHeadBytes)
	if err != nil {
		if errors.Is(err, errHeadTooLarge) {
			s.refuse(c, reasonBadRequest, http.StatusBadRequest)
			return
		}
		s.m.headFailures.Inc()
		return
	}
	req, err := ParseRequest(head)
	if err != nil {
		s.refuse(c, reasonBadRequest, http.StatusBadRequest)
		return
	}
	if req.Method == http.MethodConnect {
		_ = c.SetReadDeadline(time.Time{})
		s.connect(c, rest, req)
		return
	}
	s.serveHTTP(c, rest, req)
}

// readHead reads up to and including the first empty line, at most maxBytes in total. It returns
// the head and a reader that yields whatever the client sent after it, then the rest of r.
func readHead(r io.Reader, maxBytes int) ([]byte, io.Reader, error) {
	br := bufio.NewReaderSize(r, maxBytes)
	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		if len(head)+len(line) > maxBytes || errors.Is(err, bufio.ErrBufferFull) {
			return nil, nil, errHeadTooLarge
		}
		head = append(head, line...)
		if err != nil {
			return nil, nil, err
		}
		if s := string(line); s == "\r\n" || s == "\n" {
			break
		}
	}
	n := br.Buffered()
	if n == 0 {
		return head, r, nil
	}
	pipelined, _ := br.Peek(n)
	return head, io.MultiReader(bytes.NewReader(bytes.Clone(pipelined)), r), nil
}

func (s *Server) connect(c net.Conn, clientR io.Reader, req *Request) {
	target, err := ParseConnectTarget(req.Target)
	if err != nil || !asciiEqualFold(req.Host, req.Target) || req.ContentLength > 0 ||
		len(req.Header.Values("Proxy-Authorization")) > 1 {
		s.refuse(c, reasonBadRequest, http.StatusBadRequest)
		return
	}
	if target.Port != TunnelPort {
		s.refuse(c, reasonPort, http.StatusForbidden)
		return
	}
	up, release, status, reason := s.open(c, req, target.Host)
	if up == nil {
		// The slots are already released, so lingering over the error holds none of them.
		var extra []string
		switch status {
		case http.StatusTooManyRequests:
			extra = append(extra, "Retry-After: "+s.retryAfter())
		case http.StatusProxyAuthRequired:
			for _, ch := range s.cfg.Auth.Challenges() {
				if isFieldValue(ch) && ch != "" {
					extra = append(extra, "Proxy-Authenticate: "+ch)
				}
			}
		}
		s.refuse(c, reason, status, extra...)
		return
	}
	defer release()
	defer func() { _ = up.Close() }()

	_ = c.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	// RFC 9110 section 9.3.6: a 2xx response to CONNECT carries no Content-Length.
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		s.m.closed(reasonError).Inc()
		return
	}
	_ = c.SetWriteDeadline(time.Time{})
	s.m.opened.Inc()
	s.m.closed(s.runTunnel(c, clientR, up)).Inc()
}

// open takes the tunnel's limit slots, then authenticates and dials. On success it returns the
// upstream connection and a function that frees the per-client and global tunnel slots; on
// failure it returns the status and reason with every slot already freed. The dial slots (global
// and per client) are held through authentication and dial only.
//
// Every limit is checked before authentication, so hitting one never spends a token. Slots are
// freed with defer, so a panic in the authenticator or the dialer (recovered by serveConn) cannot
// leak them.
func (s *Server) open(c net.Conn, req *Request, host string) (net.Conn, func(), int, string) {
	if s.isClosing() {
		return nil, nil, http.StatusServiceUnavailable, reasonOverloaded
	}
	key := s.clientKey(c)
	opened := false
	if !s.perClient.acquire(key) {
		return nil, nil, http.StatusTooManyRequests, reasonRateLimited
	}
	defer func() {
		if !opened {
			s.perClient.release(key)
		}
	}()
	if !s.dialsPer.acquire(key) {
		return nil, nil, http.StatusTooManyRequests, reasonRateLimited
	}
	defer s.dialsPer.release(key)
	if !s.tunnels.acquire() {
		return nil, nil, http.StatusServiceUnavailable, reasonOverloaded
	}
	defer func() {
		if !opened {
			s.tunnels.release()
		}
	}()
	if !s.dials.acquire() {
		return nil, nil, http.StatusServiceUnavailable, reasonOverloaded
	}
	defer s.dials.release()

	up, status, reason := s.authAndDial(req, host)
	if up == nil {
		return nil, nil, status, reason
	}
	opened = true
	return up, func() {
		s.tunnels.release()
		s.perClient.release(key)
	}, status, reason
}

// authAndDial checks the credential, strictly before any DNS lookup or dial, then dials.
func (s *Server) authAndDial(req *Request, host string) (net.Conn, int, string) {
	switch err := s.cfg.Auth.Authenticate(s.ctx, req.Header.Get("Proxy-Authorization")); {
	case err == nil:
	case errors.Is(err, auth.ErrUnauthorized):
		return nil, http.StatusProxyAuthRequired, reasonUnauthorized
	default:
		return nil, http.StatusServiceUnavailable, reasonAuthUnavailable
	}
	up, err := s.cfg.Dialer.Dial(s.ctx, host)
	switch {
	case err == nil:
		return up, http.StatusOK, ""
	case errors.Is(err, netguard.ErrForbidden):
		return nil, http.StatusForbidden, reasonForbiddenAddr
	case errors.Is(err, netguard.ErrTimeout):
		return nil, http.StatusGatewayTimeout, reasonTimeout
	default:
		return nil, http.StatusBadGateway, reasonUnreachable
	}
}

func (s *Server) clientKey(c net.Conn) clientkey.Key {
	addr, ok := clientkey.AddrOf(c.RemoteAddr())
	if !ok {
		// No IP address: only possible with a non-TCP listener, which the relay never uses in
		// production (tests use in-memory pipes). Everyone on such a listener shares one bucket.
		return clientkey.Key{}
	}
	return s.cfg.Keyer.Key(addr)
}

func (s *Server) retryAfter() string {
	return strconv.Itoa(max(1, int(math.Ceil(s.cfg.RetryAfter.Seconds()))))
}

// refuse sends an error response (status line, the extra header lines, Content-Length: 0) and
// lingers briefly so the client can read it.
func (s *Server) refuse(c net.Conn, reason string, status int, extra ...string) {
	s.m.refused(reason).Inc()
	var b strings.Builder
	b.WriteString("HTTP/1.1 ")
	b.WriteString(strconv.Itoa(status))
	b.WriteByte(' ')
	b.WriteString(http.StatusText(status))
	b.WriteString("\r\n")
	for _, h := range extra {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	s.writeAndLinger(c, []byte(b.String()))
}

// writeAndLinger writes a final response, half-closes, and reads (and drops) what the client
// still sends for a short while, so the close does not turn into a reset that loses the response.
func (s *Server) writeAndLinger(c net.Conn, resp []byte) {
	_ = c.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	if _, err := c.Write(resp); err != nil {
		return
	}
	if closeWrite(c) != nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(lingerTimeout))
	_, _ = io.CopyN(io.Discard, c, 256<<10)
}

// closeWrite half-closes c: close_notify and then a TCP FIN for TLS, a FIN for TCP.
func closeWrite(c net.Conn) error {
	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.CloseWrite(); err != nil {
			return err
		}
		c = tc.NetConn()
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// hardClose closes the transport under c without a TLS close_notify, which could block on a
// client that stopped reading.
func hardClose(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		_ = tc.NetConn().Close()
		return
	}
	_ = c.Close()
}

// gate is a counting semaphore that never waits.
type gate struct {
	n   atomic.Int64
	max int64
}

func (g *gate) acquire() bool {
	if g.n.Add(1) > g.max {
		g.n.Add(-1)
		return false
	}
	return true
}

func (g *gate) release() { g.n.Add(-1) }

// clientLimiter counts tunnels, dials or connections per client key.
type clientLimiter struct {
	mu  sync.Mutex
	n   map[clientkey.Key]int
	max int
}

func (l *clientLimiter) acquire(k clientkey.Key) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[k] >= l.max {
		return false
	}
	l.n[k]++
	return true
}

func (l *clientLimiter) release(k clientkey.Key) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[k] <= 1 {
		delete(l.n, k)
		return
	}
	l.n[k]--
}
