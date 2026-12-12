// Package app wires the relay together from its configuration: the destination policy and
// dialer, the authenticators, the Privacy Pass issuer, TLS, the proxy front end and the metrics
// listener. cmd/otus-relay is a thin wrapper around Main.
//
// Privacy: nothing here logs a client address, a destination host or a credential. Log messages
// are fixed strings; errors that reach the log come from startup (files, keys, listeners), never
// from a request.
package app

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/config"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/netguard"
	"github.com/otus-foss/relay-server/internal/privacypass"
	"github.com/otus-foss/relay-server/internal/proxy"
	"github.com/otus-foss/relay-server/internal/proxyproto"
)

const (
	// HealthPath answers 200 while the relay accepts tunnels and 503 while it shuts down.
	HealthPath = "/healthz"
	// MetricsPath is the only path of the metrics listener.
	MetricsPath = "/metrics"

	// hostAddrsEvery is how often the host's own interface addresses are read again.
	hostAddrsEvery = time.Minute
	// metricsShutdownTimeout bounds the metrics listener's shutdown. Scrapes are short.
	metricsShutdownTimeout = 5 * time.Second
	// selfLookupTimeout bounds one lookup of RELAY_PUBLIC_NAME.
	selfLookupTimeout = 5 * time.Second
)

// Addrs are the addresses the relay listens on, passed to Options.Ready.
type Addrs struct {
	// Main is the address of the main listener (TLS, or plain HTTP with RELAY_UNSAFE_PLAINTEXT).
	Main net.Addr
	// Metrics is the address of the metrics listener, or nil when metrics are off.
	Metrics net.Addr
}

// Options are settings that do not come from the environment. The zero value is what the
// otus-relay command uses.
type Options struct {
	// Version is logged at startup.
	Version string
	// Ready, if set, is called once the listeners are bound and the relay accepts tunnels. Tests
	// use it to learn the addresses when RELAY_LISTEN_ADDR or RELAY_METRICS_ADDR has port 0.
	Ready func(Addrs)
	// Metrics is the registry the relay counts in and serves. Nil means metrics.Default. Tests
	// pass their own so that several relays in one process do not share counters.
	Metrics *metrics.Registry
	// MetricsListener, if set, serves the metrics instead of a listener on RELAY_METRICS_ADDR,
	// which then may be empty. Run closes it. Tests use it for a random port, which
	// RELAY_METRICS_ADDR does not allow.
	MetricsListener net.Listener

	// DialPort replaces port 443 for upstream connections, so a test can reach a fake image
	// host on a random port. Clients still have to name port 443. Tests only: zero, the default,
	// keeps 443.
	DialPort uint16
	// GenerateKey makes Privacy Pass issuer keys. Nil means fresh RSA-2048 keys. Tests only, with
	// the fixed keys of package pptest.
	GenerateKey func() (*rsa.PrivateKey, error)
	// LookupNetIP resolves RELAY_PUBLIC_NAME, whose addresses tunnels may not reach. Nil means
	// net.DefaultResolver. Tests only.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Run runs the relay described by cfg until ctx is done, then shuts down gracefully, giving
// open tunnels cfg.ShutdownTimeout to finish. It returns nil after a shutdown that ctx asked
// for, and an error if the relay could not start or a listener failed.
//
// Logs, if cfg turns them on, go to stderr. Run does not print cfg.Warnings: Main prints them
// when it reads the configuration, whether logging is on or not.
func Run(ctx context.Context, cfg *config.Config, stderr io.Writer, opts Options) error {
	logger := newLogger(cfg, stderr)
	reg := opts.Metrics
	if reg == nil {
		reg = metrics.Default
	}

	r, err := start(ctx, cfg, logger, reg, opts)
	if err != nil {
		logger.Error("relay: startup failed", "err", err)
		return err
	}
	logger.Info("relay: started", "version", opts.Version, "auth", fmt.Sprint(cfg.Auth),
		"tls", tlsMode(cfg), "metrics", r.metrics != nil)
	if opts.Ready != nil {
		opts.Ready(r.addrs)
	}

	var serveErr error
	select {
	case <-ctx.Done():
		logger.Info("relay: shutting down")
	case serveErr = <-r.errc:
		logger.Error("relay: listener failed, shutting down", "err", serveErr)
	}
	r.shutdown(cfg.ShutdownTimeout, logger)
	logger.Info("relay: stopped")
	return serveErr
}

// relay is a started relay.
type relay struct {
	addrs     Addrs
	accepting atomic.Bool
	proxy     *proxy.Server
	metrics   *http.Server
	issuer    *privacypass.Issuer
	// errc receives the first listener failure.
	errc chan error
	// stopLoops ends the background loops (interface addresses, key schedule).
	stopLoops context.CancelFunc
	// stopACME ends the requests to the ACME CA, including an issuance a handshake gave up on.
	stopACME context.CancelFunc
	loops    sync.WaitGroup
	serving  sync.WaitGroup
}

// start builds every part and starts serving. On error everything it started is stopped again.
func start(ctx context.Context, cfg *config.Config, logger *slog.Logger, reg *metrics.Registry, opts Options) (_ *relay, err error) {
	acmeCtx, stopACME := context.WithCancel(context.Background())
	r := &relay{errc: make(chan error, 2), stopACME: stopACME}
	cleanup := []func(){stopACME}
	defer func() {
		if err != nil {
			for i := len(cleanup) - 1; i >= 0; i-- {
				cleanup[i]()
			}
		}
	}()
	if opts.MetricsListener != nil {
		cleanup = append(cleanup, func() { _ = opts.MetricsListener.Close() })
	}

	// Destination rules. The host's own addresses must be known before the first tunnel: those of
	// its interfaces, and those RELAY_PUBLIC_NAME resolves to, which behind NAT are not on any.
	self := &selfName{name: cfg.PublicName, lookup: opts.LookupNetIP, logger: logger}
	host := netguard.NewHostAddrs(self.hostAddrs)
	if err := host.Refresh(); err != nil {
		return nil, fmt.Errorf("read the addresses of this machine: %w", err)
	}
	dialer := &netguard.Dialer{
		Policy: &netguard.Policy{
			SelfAddrs: cfg.SelfAddrs,
			Deny:      cfg.DenyCIDRs,
			Allow:     cfg.AllowCIDRs,
			Host:      host,
		},
		Timeout: cfg.DialTimeout,
		Port:    opts.DialPort,
	}

	tlsCfg, err := serverTLS(acmeCtx, cfg, logger)
	if err != nil {
		return nil, err
	}

	// Bind the listeners before the issuer makes keys, so a port that is taken leaves nothing
	// behind in RELAY_KEY_DIR.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on RELAY_LISTEN_ADDR: %w", err)
	}
	cleanup = append(cleanup, func() { _ = ln.Close() })
	r.addrs.Main = ln.Addr()
	// The header comes before TLS, so the PROXY protocol listener goes under the TLS one.
	if len(cfg.ProxyProtocolFrom) > 0 {
		ln = proxyproto.NewListener(ln, cfg.ProxyProtocolFrom)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	mln := opts.MetricsListener
	if mln == nil && cfg.MetricsAddr != "" {
		mln, err = lc.Listen(ctx, "tcp", cfg.MetricsAddr)
		if err != nil {
			return nil, fmt.Errorf("listen on RELAY_METRICS_ADDR: %w", err)
		}
		cleanup = append(cleanup, func() { _ = mln.Close() })
	}
	if mln != nil {
		r.addrs.Metrics = mln.Addr()
		r.metrics = metricsServer(reg)
	}

	if cfg.HasAuth(config.AuthPrivacyPass) {
		pc := issuerConfig(cfg)
		pc.Logger = logger
		pc.Metrics = reg
		pc.GenerateKey = opts.GenerateKey
		r.issuer, err = privacypass.New(pc)
		if err != nil {
			return nil, issuerError(err)
		}
		cleanup = append(cleanup, func() { _ = r.issuer.Close() })
	}
	authn, err := authenticator(cfg, r.issuer)
	if err != nil {
		return nil, err
	}

	r.proxy, err = proxy.New(proxy.Config{
		Auth:             authn,
		Dialer:           dialer,
		Handler:          r.handler(),
		Logger:           logger,
		Metrics:          reg,
		HeadTimeout:      cfg.HeaderTimeout,
		TunnelMaxBytes:   cfg.MaxTunnelBytes,
		TunnelLifetime:   cfg.TunnelLifetime,
		TunnelIdle:       cfg.IdleTimeout,
		PerClientTunnels: cfg.MaxTunnelsPerClient,
		MaxDials:         cfg.MaxDials,
		MaxTunnels:       cfg.MaxTunnels,
		// Connections in any state, including handshakes and issuance requests, scale with the
		// tunnel limits instead of staying at the proxy's fixed defaults.
		MaxConns:       scaled(cfg.MaxTunnels),
		PerClientConns: scaled(cfg.MaxTunnelsPerClient),
	})
	if err != nil {
		return nil, err
	}

	// Nothing below fails.
	loopCtx, stopLoops := context.WithCancel(context.WithoutCancel(ctx))
	r.stopLoops = stopLoops
	r.loops.Go(func() { host.Run(loopCtx, hostAddrsEvery) })
	if r.issuer != nil {
		r.loops.Go(func() { _ = r.issuer.Run(loopCtx) })
	}
	r.accepting.Store(true)
	// Each serving goroutine closes its listener: Serve leaves it open when Shutdown came first.
	r.serving.Go(func() {
		defer func() { _ = ln.Close() }()
		if err := r.proxy.Serve(ln); !errors.Is(err, proxy.ErrServerClosed) {
			r.errc <- err
		}
	})
	if mln != nil {
		r.serving.Go(func() {
			defer func() { _ = mln.Close() }()
			if err := r.metrics.Serve(mln); !errors.Is(err, http.ErrServerClosed) {
				r.errc <- err
			}
		})
	}
	return r, nil
}

// shutdown stops accepting, lets tunnels finish for up to timeout, then stops everything else.
func (r *relay) shutdown(timeout time.Duration, logger *slog.Logger) {
	r.accepting.Store(false)
	// A handshake waiting for a certificate the CA has not issued yet fails now instead of
	// holding up the shutdown.
	r.stopACME()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := r.proxy.Shutdown(ctx); err != nil {
		logger.Info("relay: shutdown timeout reached, closed the remaining tunnels")
	}
	if r.metrics != nil {
		mctx, mcancel := context.WithTimeout(context.Background(), metricsShutdownTimeout)
		if err := r.metrics.Shutdown(mctx); err != nil {
			_ = r.metrics.Close()
		}
		mcancel()
	}
	r.serving.Wait()
	r.stopLoops()
	r.loops.Wait()
	if r.issuer != nil {
		if err := r.issuer.Close(); err != nil {
			logger.Error("relay: closing the spent-token stores failed", "err", err)
		}
	}
}

// handler serves the plain HTTP requests of the main listener: /healthz, and the Privacy Pass
// issuer when it is on.
func (r *relay) handler() http.Handler {
	var issuer http.Handler
	if r.issuer != nil {
		issuer = r.issuer.Handler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == HealthPath {
			r.serveHealth(w, req)
			return
		}
		if issuer != nil {
			issuer.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
	})
}

func (r *relay) serveHealth(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !r.accepting.Load() {
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// metricsServer serves the registry at MetricsPath and nothing else.
func metricsServer(reg *metrics.Registry) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET "+MetricsPath, reg.Handler())
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// net/http logs failed handshakes and similar with the client's address. Drop them.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// issuerConfig is the Privacy Pass part of cfg.
func issuerConfig(cfg *config.Config) privacypass.Config {
	return privacypass.Config{
		PublicName:     cfg.PublicName,
		KeyDir:         cfg.KeyDir,
		Rotation:       cfg.KeyRotation,
		PoWBits:        cfg.PoWBits,
		IssuancePerDay: cfg.IssuancePerDay,
		BatchMax:       cfg.BatchMax,
		SpentCap:       int64(cfg.SpentMax),

		AllowMissingSpentStore: cfg.UnsafeAllowMissingSpentStore,
		AllowKeyReset:          cfg.UnsafeKeyReset,
	}
}

// issuerError adds to the issuer's recovery errors what the operator can do, in the names of the
// relay's settings.
func issuerError(err error) error {
	const doc = " (docs/configuration.md, Recovering the issuer)"
	switch {
	case errors.Is(err, privacypass.ErrNoKeyFits):
		return fmt.Errorf("%w. Check the clock. If it is right, set RELAY_UNSAFE_KEY_RESET=true for one "+
			"start: the relay retires the old keys and makes a new one, and the tokens the apps hold stop "+
			"working"+doc, err)
	case errors.Is(err, privacypass.ErrSpentStoreMissing):
		return fmt.Errorf("%w. Remove that key file from RELAY_KEY_DIR to retire the key, or set "+
			"RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE=true for one start to accept that"+doc, err)
	}
	return err
}

// authenticator builds the authenticator of RELAY_AUTH. privacypass and static are picked by the
// scheme of the Proxy-Authorization value, so a credential only ever reaches the mode it is for:
// a Bearer secret never counts as a malformed Privacy Pass token, and a PrivateToken never goes
// through the static comparison. none admits everyone and stands alone.
func authenticator(cfg *config.Config, issuer *privacypass.Issuer) (auth.Authenticator, error) {
	if cfg.HasAuth(config.AuthNone) {
		// config refuses this already; check again, an open proxy must never happen by accident.
		if !cfg.AllowUnauthenticated || len(cfg.Auth) != 1 {
			return nil, errors.New("RELAY_AUTH: none needs RELAY_ALLOW_UNAUTHENTICATED=true and no other mode")
		}
		return auth.None{}, nil
	}
	var d schemeAuth
	for _, mode := range cfg.Auth {
		switch mode {
		case config.AuthPrivacyPass:
			if issuer == nil {
				return nil, errors.New("privacypass: issuer missing")
			}
			d.add("PrivateToken", issuer)
		case config.AuthStatic:
			s, err := auth.NewStatic(cfg.StaticTokenValues())
			if err != nil {
				return nil, fmt.Errorf("RELAY_STATIC_TOKENS: %w", err)
			}
			d.add("Bearer", s)
		default:
			return nil, fmt.Errorf("RELAY_AUTH: unknown mode %q", mode)
		}
	}
	if len(d.modes) == 0 {
		return nil, errors.New("RELAY_AUTH: no authentication mode")
	}
	return &d, nil
}

// schemeAuth hands a Proxy-Authorization value to the authenticator of its scheme, matched
// without regard to case (RFC 9110 section 11.1). A value with no scheme, or one no mode uses,
// is refused without asking any of them. A 407 carries the challenges of every mode, in the
// configured order.
type schemeAuth struct {
	modes []schemeMode
}

type schemeMode struct {
	scheme string
	auth.Authenticator
}

func (d *schemeAuth) add(scheme string, a auth.Authenticator) {
	d.modes = append(d.modes, schemeMode{scheme, a})
}

// Authenticate implements auth.Authenticator.
func (d *schemeAuth) Authenticate(ctx context.Context, value string) error {
	scheme, _, _ := strings.Cut(value, " ")
	for _, m := range d.modes {
		if strings.EqualFold(scheme, m.scheme) {
			return m.Authenticate(ctx, value)
		}
	}
	return auth.ErrUnauthorized
}

// Challenges implements auth.Authenticator.
func (d *schemeAuth) Challenges() []string {
	var out []string
	for _, m := range d.modes {
		out = append(out, m.Challenges()...)
	}
	return out
}

// serverTLS returns the TLS config of the main listener, or nil for plain HTTP. With ACME, the
// requests to the CA end when acmeCtx does.
func serverTLS(acmeCtx context.Context, cfg *config.Config, logger *slog.Logger) (*tls.Config, error) {
	switch {
	case cfg.UnsafePlaintext:
		return nil, nil
	case cfg.ACME:
		// TLS-ALPN-01 only: the validation arrives on this listener with ALPN acme-tls/1. There
		// is no port 80 listener, so HTTP-01 is never offered.
		if err := os.MkdirAll(cfg.ACMECacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("RELAY_ACME_CACHE_DIR: %w", err)
		}
		if fi, err := os.Stat(cfg.ACMECacheDir); err == nil && fi.Mode().Perm()&0o077 != 0 {
			// MkdirAll keeps the mode of a directory that exists already.
			logger.Warn("relay: RELAY_ACME_CACHE_DIR is accessible to group or others; it holds the "+
				"certificate's private key, restrict it to the relay user (chmod 700)",
				"mode", fmt.Sprintf("%#o", fi.Mode().Perm()))
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.PublicName),
			Cache:      autocert.DirCache(cfg.ACMECacheDir),
			Email:      cfg.ACMEEmail,
			Client: &acme.Client{
				DirectoryURL: cfg.ACMEDirectoryURL,
				HTTPClient:   &http.Client{Transport: &boundTransport{base: acmeTransport(), ctx: acmeCtx}},
			},
		}
		return proxy.TLSConfig(handshakeBound(m.GetCertificate), proxy.ACMEProtocol), nil
	case cfg.TLSCertFile != "":
		// Read once. A renewed certificate takes effect at the next start.
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("RELAY_TLS_CERT_FILE and RELAY_TLS_KEY_FILE: %w", err)
		}
		return proxy.TLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &cert, nil
		}), nil
	}
	return nil, errors.New("no TLS source")
}

// handshakeBound returns get, made to give up when the handshake does. autocert.Manager's
// GetCertificate requests a missing certificate on its own context, for up to 5 minutes, and a
// handshake (and so the proxy's Shutdown) would wait for it. The request goes on in the
// background, bounded by autocert's timeout and the ACME client's context, and a later handshake
// gets its result.
func handshakeBound(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		type result struct {
			cert *tls.Certificate
			err  error
		}
		done := make(chan result, 1)
		go func() {
			cert, err := get(hello)
			done <- result{cert, err}
		}()
		select {
		case r := <-done:
			return r.cert, r.err
		case <-hello.Context().Done():
			return nil, hello.Context().Err()
		}
	}
}

// acmeTransport is the HTTP transport to the ACME CA: Go's default, proxy from the environment
// included.
func acmeTransport() http.RoundTripper {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		return t.Clone()
	}
	return http.DefaultTransport
}

// boundTransport ends every request when ctx is done, as well as when the request's own context
// is. The ACME client of autocert runs on contexts the relay cannot cancel; this one ends them at
// shutdown.
type boundTransport struct {
	base http.RoundTripper
	ctx  context.Context
}

// RoundTrip implements http.RoundTripper.
func (t *boundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	end := func() {
		stop()
		cancel()
	}
	res, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		end()
		return nil, err
	}
	res.Body = &endOnClose{ReadCloser: res.Body, end: end}
	return res, nil
}

// endOnClose calls end once the body is closed.
type endOnClose struct {
	io.ReadCloser
	end func()
}

func (b *endOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.end()
	return err
}

// selfName adds the addresses of RELAY_PUBLIC_NAME to the machine's own addresses, so a tunnel
// cannot reach the relay through its own name when the public address is not on an interface,
// as behind NAT. RELAY_SELF_ADDRS stays the way to name addresses the name does not resolve to.
type selfName struct {
	name   string // RELAY_PUBLIC_NAME, or empty
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	logger *slog.Logger

	mu     sync.Mutex
	last   []netip.Addr // the last successful lookup
	warned bool
}

// hostAddrs is the source of netguard.HostAddrs: the interface addresses and the name's.
func (s *selfName) hostAddrs() ([]netip.Addr, error) {
	addrs, err := netguard.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return append(addrs, s.resolve()...), nil
}

// resolve looks the name up. A failure keeps the addresses of the last lookup and is logged
// once: it is not fatal, the relay's other rules still hold, and RELAY_SELF_ADDRS covers it.
func (s *selfName) resolve() []netip.Addr {
	if s.name == "" {
		return nil
	}
	lookup := s.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	ctx, cancel := context.WithTimeout(context.Background(), selfLookupTimeout)
	defer cancel()
	addrs, err := lookup(ctx, "ip", s.name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || len(addrs) == 0 {
		if !s.warned {
			s.warned = true
			// No error text: it would name a resolver address.
			s.logger.Warn("relay: could not resolve RELAY_PUBLIC_NAME; tunnels to the relay's own " +
				"public addresses are refused only if they are on an interface or in RELAY_SELF_ADDRS")
		}
		return s.last
	}
	// Loopback is refused by the built-in rules already; leaving it out keeps a test relay whose
	// name points at 127.0.0.1 able to reach a fake upstream through RELAY_ALLOW_CIDRS, as
	// netguard.InterfaceAddrs does.
	var out []netip.Addr
	for _, a := range addrs {
		if !a.Unmap().IsLoopback() {
			out = append(out, a)
		}
	}
	s.last = out
	return out
}

func tlsMode(cfg *config.Config) string {
	switch {
	case cfg.UnsafePlaintext:
		return "off"
	case cfg.ACME:
		return "acme"
	}
	return "files"
}

// scaled returns 4n, the connection limit for a tunnel limit of n, without overflowing.
func scaled(n int) int {
	const factor = 4
	if n > int(^uint(0)>>1)/factor {
		return n
	}
	return factor * n
}

// newLogger logs to stderr at cfg's level and format, or nowhere when logging is off.
func newLogger(cfg *config.Config, stderr io.Writer) *slog.Logger {
	level, on := cfg.LogLevel.Slog()
	if !on {
		return slog.New(slog.DiscardHandler)
	}
	ho := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == config.LogJSON {
		return slog.New(slog.NewJSONHandler(stderr, ho))
	}
	return slog.New(slog.NewTextHandler(stderr, ho))
}
