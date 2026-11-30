// Package config reads the relay's settings from environment variables and checks them.
// docs/configuration.md describes every variable.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuthMode is one way a client may authenticate (RELAY_AUTH).
type AuthMode string

// The authentication modes of docs/protocol.md.
const (
	AuthPrivacyPass AuthMode = "privacypass"
	AuthStatic      AuthMode = "static"
	AuthNone        AuthMode = "none"
)

// LogLevel is the value of RELAY_LOG.
type LogLevel string

// The log levels. LogOff, the default, logs nothing.
const (
	LogOff   LogLevel = "off"
	LogError LogLevel = "error"
	LogInfo  LogLevel = "info"
	LogDebug LogLevel = "debug"
)

// Slog returns the slog level for l. It returns false for LogOff.
func (l LogLevel) Slog() (slog.Level, bool) {
	switch l {
	case LogError:
		return slog.LevelError, true
	case LogInfo:
		return slog.LevelInfo, true
	case LogDebug:
		return slog.LevelDebug, true
	}
	return 0, false
}

// LogFormat is the value of RELAY_LOG_FORMAT.
type LogFormat string

// The log formats.
const (
	LogText LogFormat = "text"
	LogJSON LogFormat = "json"
)

// Secret is a static token. Printing, logging or marshalling one gives "[redacted]", so a
// Config can be printed without leaking tokens. Use Reveal for the value.
type Secret string

const redacted = "[redacted]"

// Reveal returns the token.
func (s Secret) Reveal() string { return string(s) }

// String returns "[redacted]".
func (Secret) String() string { return redacted }

// GoString returns "[redacted]".
func (Secret) GoString() string { return redacted }

// Format writes "[redacted]" for every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue returns "[redacted]".
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText returns "[redacted]".
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Limits and defaults that other packages or the docs name.
const (
	// KeyPublishAhead is how long before use a new issuer key appears in the directory.
	KeyPublishAhead = 48 * time.Hour
	// MinKeyRotation is the shortest RELAY_KEY_ROTATION.
	MinKeyRotation = 72 * time.Hour
	// MinStaticTokenLen is the shortest static token.
	MinStaticTokenLen = 32
	// MaxStaticTokenLen is the longest static token. The request head is at most 8 KiB.
	MaxStaticTokenLen = 512

	defaultStateDir         = "/var/lib/otus-relay"
	defaultACMEDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
	maxPoWBits              = 32
	maxBatchMax             = 1000
	maxTokensFileSize       = 1 << 20
)

// Config is the relay's checked configuration.
type Config struct {
	// ListenAddr is the host:port of the main listener (RELAY_LISTEN_ADDR).
	ListenAddr string
	// PublicName is the relay's DNS name, lower case, or empty (RELAY_PUBLIC_NAME).
	PublicName string

	// TLSCertFile and TLSKeyFile are both set or both empty.
	TLSCertFile string
	TLSKeyFile  string
	// ACME turns on automatic certificates. It excludes the certificate files.
	ACME             bool
	ACMEEmail        string
	ACMECacheDir     string
	ACMEDirectoryURL string
	// UnsafePlaintext makes the main listener plain HTTP. Tests and local development only.
	UnsafePlaintext bool

	// Auth lists the enabled modes in the order given, without duplicates.
	Auth []AuthMode
	// StaticTokens holds the tokens from RELAY_STATIC_TOKENS and RELAY_STATIC_TOKENS_FILE,
	// without duplicates. It is empty unless Auth has AuthStatic.
	StaticTokens []Secret
	// AllowUnauthenticated is true when the operator allowed AuthNone.
	AllowUnauthenticated bool

	// Privacy Pass.
	KeyDir         string
	KeyRotation    time.Duration
	KeyMirror      string // https URL or empty
	SpentMax       int    // spent nonces kept per key
	PoWBits        int    // 0 turns proof of work off
	IssuancePerDay int    // tokens per client per 24 hours, 0 is no limit
	BatchMax       int    // tokens per batch request

	// Tunnel limits.
	MaxTunnelBytes      int64
	TunnelLifetime      time.Duration
	IdleTimeout         time.Duration
	HeaderTimeout       time.Duration
	DialTimeout         time.Duration
	MaxTunnelsPerClient int
	MaxDials            int
	MaxTunnels          int

	// Destination rules. Prefixes are masked, and IPv4-mapped IPv6 is unmapped.
	SelfAddrs  []netip.Prefix
	DenyCIDRs  []netip.Prefix
	AllowCIDRs []netip.Prefix // testing only

	// MetricsAddr is the host:port of the metrics listener, or empty for none.
	MetricsAddr        string
	MetricsAllowPublic bool

	LogLevel  LogLevel
	LogFormat LogFormat

	ShutdownTimeout time.Duration

	// Warnings lists settings that are valid but risky or without effect. They name variables
	// and never hold a secret. Print them at startup even when logging is off.
	Warnings []string
}

// HasAuth reports whether mode is enabled.
func (c *Config) HasAuth(mode AuthMode) bool { return slices.Contains(c.Auth, mode) }

// StaticTokenValues returns the static tokens as plain strings, for the authenticator.
func (c *Config) StaticTokenValues() []string {
	out := make([]string, len(c.StaticTokens))
	for i, t := range c.StaticTokens {
		out[i] = t.Reveal()
	}
	return out
}

// Error is one problem with one variable.
type Error struct {
	Var string
	Msg string
}

func (e *Error) Error() string { return e.Var + ": " + e.Msg }

// Load reads the configuration with getenv, such as os.Getenv, and checks it. It reports every
// problem at once: the error joins one *Error per problem, each naming its variable. An empty
// value counts as unset. Errors and warnings never contain a static token.
//
// Load cannot see variables it does not ask for. Use LoadEnviron, or UnknownVars, to catch
// misspelled names.
func Load(getenv func(string) string) (*Config, error) {
	l := &loader{getenv: getenv, bad: map[string]bool{}}
	c := &Config{}

	c.ListenAddr = l.listenAddr("RELAY_LISTEN_ADDR", ":443")
	c.PublicName = l.dnsName("RELAY_PUBLIC_NAME")

	c.TLSCertFile = l.str("RELAY_TLS_CERT_FILE", "")
	c.TLSKeyFile = l.str("RELAY_TLS_KEY_FILE", "")
	c.ACME = l.boolean("RELAY_ACME")
	c.ACMEEmail = l.email("RELAY_ACME_EMAIL")
	c.ACMECacheDir = l.str("RELAY_ACME_CACHE_DIR", defaultStateDir+"/acme")
	c.ACMEDirectoryURL = l.httpsURL("RELAY_ACME_DIRECTORY_URL", defaultACMEDirectoryURL)
	c.UnsafePlaintext = l.boolean("RELAY_UNSAFE_PLAINTEXT")
	l.checkTLS(c)

	c.Auth = l.authModes("RELAY_AUTH")
	c.AllowUnauthenticated = l.boolean("RELAY_ALLOW_UNAUTHENTICATED")
	l.checkAuth(c)
	c.StaticTokens = l.staticTokens(c.HasAuth(AuthStatic))

	c.KeyDir = l.str("RELAY_KEY_DIR", defaultStateDir+"/keys")
	c.KeyRotation = l.duration("RELAY_KEY_ROTATION", 720*time.Hour, MinKeyRotation)
	c.KeyMirror = l.httpsURL("RELAY_KEY_MIRROR", "")
	c.SpentMax = l.integer("RELAY_SPENT_MAX", 50_000_000, 1, maxInt)
	c.PoWBits = l.integer("RELAY_POW_BITS", 22, 0, maxPoWBits)
	c.IssuancePerDay = l.integer("RELAY_ISSUANCE_PER_DAY", 5000, 0, maxInt)
	c.BatchMax = l.integer("RELAY_BATCH_MAX", 100, 1, maxBatchMax)

	c.MaxTunnelBytes = int64(l.integer("RELAY_MAX_TUNNEL_BYTES", 16<<20, 1, maxInt))
	c.TunnelLifetime = l.duration("RELAY_TUNNEL_LIFETIME", 60*time.Second, minDuration)
	c.IdleTimeout = l.duration("RELAY_IDLE_TIMEOUT", 15*time.Second, minDuration)
	c.HeaderTimeout = l.duration("RELAY_HEADER_TIMEOUT", 10*time.Second, minDuration)
	c.DialTimeout = l.duration("RELAY_DIAL_TIMEOUT", 10*time.Second, minDuration)
	c.MaxTunnelsPerClient = l.integer("RELAY_MAX_TUNNELS_PER_CLIENT", 16, 1, maxInt)
	c.MaxDials = l.integer("RELAY_MAX_DIALS", 256, 1, maxInt)
	c.MaxTunnels = l.integer("RELAY_MAX_TUNNELS", 4096, 1, maxInt)

	c.SelfAddrs = l.prefixes("RELAY_SELF_ADDRS")
	c.DenyCIDRs = l.prefixes("RELAY_DENY_CIDRS")
	c.AllowCIDRs = l.prefixes("RELAY_ALLOW_CIDRS")
	if len(c.AllowCIDRs) > 0 {
		l.warn("RELAY_ALLOW_CIDRS lets tunnels reach addresses the relay refuses by default. " +
			"Use it only for tests.")
	}

	c.MetricsAllowPublic = l.boolean("RELAY_METRICS_ALLOW_PUBLIC")
	c.MetricsAddr = l.metricsAddr("RELAY_METRICS_ADDR", c.MetricsAllowPublic)

	c.LogLevel = oneOf(l, "RELAY_LOG", LogOff, LogOff, LogError, LogInfo, LogDebug)
	c.LogFormat = oneOf(l, "RELAY_LOG_FORMAT", LogText, LogText, LogJSON)
	c.ShutdownTimeout = l.duration("RELAY_SHUTDOWN_TIMEOUT", 30*time.Second, minDuration)

	if len(l.errs) > 0 {
		return nil, errors.Join(l.errs...)
	}
	c.Warnings = l.warnings
	return c, nil
}

// LoadEnviron is Load for a full environment, such as os.Environ(). It also adds a warning
// for every RELAY_ variable the relay does not know.
func LoadEnviron(environ []string) (*Config, error) {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		if name, value, ok := strings.Cut(kv, "="); ok {
			env[name] = value
		}
	}
	c, err := Load(func(name string) string { return env[name] })
	if err != nil {
		return nil, err
	}
	c.Warnings = append(c.Warnings, UnknownVars(environ)...)
	return c, nil
}

const (
	maxInt      = int(^uint(0) >> 1)
	minDuration = time.Millisecond
	maxEcho     = 48
)

type loader struct {
	getenv   func(string) string
	errs     []error
	warnings []string
	// bad holds the variables with a problem, so that a rule across variables does not report
	// a second problem that only follows from the first.
	bad map[string]bool
}

func (l *loader) fail(name, format string, args ...any) {
	l.errs = append(l.errs, &Error{Var: name, Msg: fmt.Sprintf(format, args...)})
	l.bad[name] = true
}

func (l *loader) warn(msg string) { l.warnings = append(l.warnings, msg) }

// get returns the trimmed value of name. Empty means unset.
func (l *loader) get(name string) string { return strings.TrimSpace(l.getenv(name)) }

// echo quotes a value for an error message, cut to a sane length. Never pass it a secret.
func echo(v string) string {
	if r := []rune(v); len(r) > maxEcho {
		v = string(r[:maxEcho]) + "…"
	}
	return strconv.Quote(v)
}

func (l *loader) str(name, def string) string {
	if v := l.get(name); v != "" {
		return v
	}
	return def
}

func (l *loader) boolean(name string) bool {
	v := l.get(name)
	switch strings.ToLower(v) {
	case "":
		return false
	case "true", "1":
		return true
	case "false", "0":
		return false
	}
	l.fail(name, "%s is not a boolean (use true, false, 1 or 0)", echo(v))
	return false
}

func (l *loader) integer(name string, def, lo, hi int) int {
	v := l.get(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail(name, "%s is not a whole number", echo(v))
		return def
	}
	if n < lo || n > hi {
		if hi == maxInt {
			l.fail(name, "%d is too small (the smallest value is %d)", n, lo)
		} else {
			l.fail(name, "%d is out of range (%d to %d)", n, lo, hi)
		}
		return def
	}
	return n
}

func (l *loader) duration(name string, def, lo time.Duration) time.Duration {
	v := l.get(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail(name, "%s is not a duration (use a value such as %s)", echo(v), def)
		return def
	}
	if d < lo {
		if lo == minDuration {
			l.fail(name, "%s must be greater than zero", echo(v))
		} else {
			l.fail(name, "%s is too short (the shortest value is %s)", echo(v), lo)
		}
		return def
	}
	return d
}

// oneOf reads a choice from a fixed list, ignoring case.
func oneOf[T ~string](l *loader, name string, def T, choices ...T) T {
	v := strings.ToLower(l.get(name))
	if v == "" {
		return def
	}
	if slices.Contains(choices, T(v)) {
		return T(v)
	}
	names := make([]string, len(choices))
	for i, c := range choices {
		names[i] = string(c)
	}
	l.fail(name, "%s is not one of %s", echo(v), strings.Join(names, ", "))
	return def
}

// list splits a comma list. It reports empty entries and returns nil for an unset variable.
func (l *loader) list(name string) []string {
	v := l.get(name)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
		if parts[i] == "" {
			l.fail(name, "entry %d is empty (check for a stray comma)", i+1)
			return nil
		}
	}
	return parts
}

func splitHostPort(v string) (host string, port int, err error) {
	host, p, err := net.SplitHostPort(v)
	if err != nil {
		return "", 0, errors.New("is not host:port")
	}
	port, err = strconv.Atoi(p)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, errors.New("has a port that is not a number from 0 to 65535")
	}
	if strings.ContainsAny(host, " \t/") {
		return "", 0, errors.New("has a host that is not an address or a name")
	}
	return host, port, nil
}

func (l *loader) listenAddr(name, def string) string {
	v := l.str(name, def)
	if _, _, err := splitHostPort(v); err != nil {
		l.fail(name, "%s %s (use a value such as :443 or 192.0.2.1:443)", echo(v), err)
		return def
	}
	return v
}

func (l *loader) metricsAddr(name string, allowPublic bool) string {
	v := l.get(name)
	if v == "" {
		return ""
	}
	host, port, err := splitHostPort(v)
	if err != nil {
		l.fail(name, "%s %s (use a value such as 127.0.0.1:9090)", echo(v), err)
		return ""
	}
	if port == 0 {
		l.fail(name, "%s needs a port from 1 to 65535", echo(v))
		return ""
	}
	if isLoopbackHost(host) {
		return v
	}
	if !allowPublic {
		l.fail(name, "%s is not a loopback address. Use 127.0.0.1 or [::1], or set "+
			"RELAY_METRICS_ALLOW_PUBLIC=true if the metrics port is firewalled", echo(v))
		return ""
	}
	l.warn("RELAY_METRICS_ADDR is not a loopback address. Anyone who can reach it can read " +
		"the counters. Firewall the port.")
	return v
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// dnsName reads a DNS host name: lower case, no trailing dot, letters, digits and hyphens.
func (l *loader) dnsName(name string) string {
	v := strings.ToLower(strings.TrimSuffix(l.get(name), "."))
	if v == "" {
		return ""
	}
	if msg := checkDNSName(v); msg != "" {
		l.fail(name, "%s %s (use a name such as relay.example.com)", echo(v), msg)
		return ""
	}
	return v
}

func checkDNSName(v string) string {
	if _, err := netip.ParseAddr(v); err == nil {
		return "is an IP address, not a DNS name"
	}
	if len(v) > 253 {
		return "is longer than 253 characters"
	}
	for label := range strings.SplitSeq(v, ".") {
		if label == "" || len(label) > 63 {
			return "has a label that is empty or longer than 63 characters"
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "has a label that starts or ends with a hyphen"
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "is not a DNS name: only letters, digits, hyphens and dots, no scheme, port or path"
			}
		}
	}
	return ""
}

func (l *loader) email(name string) string {
	v := l.get(name)
	if v == "" {
		return ""
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v {
		l.fail(name, "%s is not an email address", echo(v))
		return ""
	}
	return v
}

func (l *loader) httpsURL(name, def string) string {
	v := l.get(name)
	if v == "" {
		return def
	}
	u, err := url.Parse(v)
	switch {
	case err != nil:
		l.fail(name, "%s is not a URL", echo(v))
	case u.Scheme != "https":
		l.fail(name, "%s must be an https:// URL", echo(v))
	case u.Hostname() == "":
		l.fail(name, "%s has no host", echo(v))
	case u.User != nil:
		l.fail(name, "the URL must not hold a user name or password")
	default:
		return v
	}
	return def
}

func (l *loader) checkTLS(c *Config) {
	files := c.TLSCertFile != "" || c.TLSKeyFile != ""
	if c.TLSCertFile != "" && c.TLSKeyFile == "" {
		l.fail("RELAY_TLS_KEY_FILE", "is required with RELAY_TLS_CERT_FILE")
	}
	if c.TLSKeyFile != "" && c.TLSCertFile == "" {
		l.fail("RELAY_TLS_CERT_FILE", "is required with RELAY_TLS_KEY_FILE")
	}
	switch {
	case c.ACME && files:
		l.fail("RELAY_ACME", "cannot be used together with RELAY_TLS_CERT_FILE and "+
			"RELAY_TLS_KEY_FILE. Pick one")
	case c.UnsafePlaintext && (c.ACME || files):
		l.fail("RELAY_UNSAFE_PLAINTEXT", "cannot be used together with RELAY_ACME or the "+
			"certificate files. Pick one")
	case l.bad["RELAY_ACME"] || l.bad["RELAY_UNSAFE_PLAINTEXT"]:
		// The TLS source is unknown until the boolean is fixed.
	case !c.ACME && !files && !c.UnsafePlaintext:
		l.fail("RELAY_ACME", "no TLS source. Set RELAY_ACME=true, or set RELAY_TLS_CERT_FILE "+
			"and RELAY_TLS_KEY_FILE")
	}
	if c.ACME && c.PublicName == "" && !l.bad["RELAY_PUBLIC_NAME"] {
		l.fail("RELAY_PUBLIC_NAME", "is required with RELAY_ACME: the certificate is issued "+
			"for this name")
	}
	if c.UnsafePlaintext {
		l.warn("RELAY_UNSAFE_PLAINTEXT is on. The relay listens without TLS, so tokens and " +
			"destination names cross the network in the clear. Use it only for tests.")
	}
}

func (l *loader) authModes(name string) []AuthMode {
	parts := l.list(name)
	if parts == nil {
		if l.get(name) != "" {
			return nil // list already reported the problem
		}
		return []AuthMode{AuthPrivacyPass}
	}
	var modes []AuthMode
	for _, p := range parts {
		m := AuthMode(strings.ToLower(p))
		switch m {
		case AuthPrivacyPass, AuthStatic, AuthNone:
		default:
			l.fail(name, "%s is not one of privacypass, static, none", echo(p))
			return nil
		}
		if slices.Contains(modes, m) {
			l.fail(name, "%s is listed twice", m)
			return nil
		}
		modes = append(modes, m)
	}
	return modes
}

func (l *loader) checkAuth(c *Config) {
	if c.HasAuth(AuthNone) {
		switch {
		case len(c.Auth) > 1:
			l.fail("RELAY_AUTH", "none cannot be combined with other modes: it lets every "+
				"client in")
		case l.bad["RELAY_ALLOW_UNAUTHENTICATED"]:
		case !c.AllowUnauthenticated:
			l.fail("RELAY_AUTH", "none needs RELAY_ALLOW_UNAUTHENTICATED=true. Without "+
				"authentication the relay is an open proxy")
		default:
			l.warn("RELAY_AUTH=none: the relay is an open proxy. Use it only for local tests.")
		}
	}
	if c.HasAuth(AuthPrivacyPass) && c.PublicName == "" && !l.bad["RELAY_PUBLIC_NAME"] {
		l.fail("RELAY_PUBLIC_NAME", "is required with RELAY_AUTH=privacypass: tokens are "+
			"bound to this name")
	}
}

// prefixes reads a comma list of IP addresses and CIDRs.
func (l *loader) prefixes(name string) []netip.Prefix {
	var out []netip.Prefix
	for i, p := range l.list(name) {
		pfx, err := parsePrefix(p)
		if err != nil {
			l.fail(name, "entry %d, %s, is not an IP address or a CIDR such as 203.0.113.7 "+
				"or 2001:db8::/32", i+1, echo(p))
			return nil
		}
		if !slices.Contains(out, pfx) {
			out = append(out, pfx)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, errors.New("zone")
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	// ::ffff:10.0.0.0/104 means 10.0.0.0/8.
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	return pfx.Masked(), nil
}
