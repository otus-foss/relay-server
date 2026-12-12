package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/privacypass"
)

const (
	tokenA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 43 characters
	tokenB = "0123456789abcdefABCDEF-._~+/0123456789ab=="
)

type env map[string]string

func (e env) getenv(name string) string { return e[name] }

// with returns a copy of e with the given pairs set. An empty value unsets a variable.
func (e env) with(pairs ...string) env {
	out := env{}
	for k, v := range e {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

// base is the smallest configuration a self-hoster runs: ACME and one static token.
var base = env{
	"RELAY_PUBLIC_NAME":   "relay.example.com",
	"RELAY_ACME":          "true",
	"RELAY_AUTH":          "static",
	"RELAY_STATIC_TOKENS": tokenA,
}

// local is the test setup of docs/configuration.md: plain HTTP without authentication, on
// loopback.
var local = env{
	"RELAY_LISTEN_ADDR":           "127.0.0.1:8080",
	"RELAY_UNSAFE_PLAINTEXT":      "true",
	"RELAY_AUTH":                  "none",
	"RELAY_ALLOW_UNAUTHENTICATED": "true",
}

func mustLoad(t *testing.T, e env) *Config {
	t.Helper()
	c, err := Load(e.getenv)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

// problems returns the variables Load complains about, in order.
func problems(t *testing.T, err error) []*Error {
	t.Helper()
	if err == nil {
		return nil
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("Load error is not a joined error: %T", err)
	}
	var out []*Error
	for _, e := range joined.Unwrap() {
		var ce *Error
		if !errors.As(e, &ce) {
			t.Fatalf("problem is not a *config.Error: %T %v", e, e)
		}
		out = append(out, ce)
	}
	return out
}

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestDefaults(t *testing.T) {
	// The Otus-style setup: only the name and a TLS source are set.
	got := mustLoad(t, env{"RELAY_PUBLIC_NAME": "Relay.Example.com.", "RELAY_ACME": "1"})
	want := &Config{
		ListenAddr:          ":443",
		PublicName:          "relay.example.com",
		ACME:                true,
		ACMECacheDir:        "/var/lib/otus-relay/acme",
		ACMEDirectoryURL:    "https://acme-v02.api.letsencrypt.org/directory",
		Auth:                []AuthMode{AuthPrivacyPass},
		KeyDir:              "/var/lib/otus-relay/keys",
		KeyRotation:         30 * 24 * time.Hour,
		SpentMax:            50_000_000,
		PoWBits:             22,
		IssuancePerDay:      5000,
		BatchMax:            100,
		MaxTunnelBytes:      16 << 20,
		TunnelLifetime:      60 * time.Second,
		IdleTimeout:         15 * time.Second,
		HeaderTimeout:       10 * time.Second,
		DialTimeout:         10 * time.Second,
		MaxTunnelsPerClient: 16,
		MaxDials:            256,
		MaxTunnels:          4096,
		LogLevel:            LogOff,
		LogFormat:           LogText,
		ShutdownTimeout:     30 * time.Second,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("defaults:\n got %+v\nwant %+v", got, want)
	}
}

func TestEveryVariable(t *testing.T) {
	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	if err := os.WriteFile(tokens, []byte("# two tokens\n\n  "+tokenB+"  \r\n"+tokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := mustLoad(t, env{
		"RELAY_LISTEN_ADDR":                      " [::1]:8443 ",
		"RELAY_PROXY_PROTOCOL_FROM":              "127.0.0.1, 172.17.0.1/16, ::ffff:192.0.2.1",
		"RELAY_PUBLIC_NAME":                      "relay.example.com",
		"RELAY_TLS_CERT_FILE":                    "/etc/otus-relay/tls.crt",
		"RELAY_TLS_KEY_FILE":                     "/etc/otus-relay/tls.key",
		"RELAY_ACME":                             "false",
		"RELAY_ACME_EMAIL":                       "ops@example.com",
		"RELAY_ACME_CACHE_DIR":                   "/data/acme",
		"RELAY_ACME_DIRECTORY_URL":               "https://acme-staging-v02.api.letsencrypt.org/directory",
		"RELAY_UNSAFE_PLAINTEXT":                 "0",
		"RELAY_UNSAFE_PUBLIC_LISTENER":           "false",
		"RELAY_AUTH":                             "Static, privacypass",
		"RELAY_STATIC_TOKENS":                    tokenA + " , " + tokenA,
		"RELAY_STATIC_TOKENS_FILE":               tokens,
		"RELAY_ALLOW_UNAUTHENTICATED":            "FALSE",
		"RELAY_KEY_DIR":                          "/data/keys",
		"RELAY_KEY_ROTATION":                     "72h",
		"RELAY_KEY_MIRROR":                       "https://raw.githubusercontent.com/example/keys/main/relay.json",
		"RELAY_SPENT_MAX":                        "1000",
		"RELAY_POW_BITS":                         "0",
		"RELAY_ISSUANCE_PER_DAY":                 "0",
		"RELAY_BATCH_MAX":                        "253",
		"RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE": "true",
		"RELAY_UNSAFE_KEY_RESET":                 "1",
		"RELAY_MAX_TUNNEL_BYTES":                 "1048576",
		"RELAY_TUNNEL_LIFETIME":                  "2m",
		"RELAY_IDLE_TIMEOUT":                     "30s",
		"RELAY_HEADER_TIMEOUT":                   "5s",
		"RELAY_DIAL_TIMEOUT":                     "1500ms",
		"RELAY_MAX_TUNNELS_PER_CLIENT":           "4",
		"RELAY_MAX_DIALS":                        "32",
		"RELAY_MAX_TUNNELS":                      "128",
		"RELAY_SELF_ADDRS":                       "203.0.113.7, 2001:db8::1, ::ffff:198.51.100.9",
		"RELAY_DENY_CIDRS":                       "198.51.100.77/24,2001:db8:1::/48,198.51.100.0/24,::ffff:10.0.0.0/104",
		"RELAY_ALLOW_CIDRS":                      "127.0.0.1/32, ::1, 10.1.2.3/16, ::ffff:192.168.7.0/120, fd00:1234::/32",
		"RELAY_METRICS_ADDR":                     "127.0.0.1:9090",
		"RELAY_METRICS_ALLOW_PUBLIC":             "false",
		"RELAY_LOG":                              "DEBUG",
		"RELAY_LOG_FORMAT":                       "json",
		"RELAY_SHUTDOWN_TIMEOUT":                 "5s",
	})
	want := &Config{
		ListenAddr:                   "[::1]:8443",
		ProxyProtocolFrom:            prefixes(t, "127.0.0.1/32", "172.17.0.0/16", "192.0.2.1/32"),
		PublicName:                   "relay.example.com",
		TLSCertFile:                  "/etc/otus-relay/tls.crt",
		TLSKeyFile:                   "/etc/otus-relay/tls.key",
		ACMEEmail:                    "ops@example.com",
		ACMECacheDir:                 "/data/acme",
		ACMEDirectoryURL:             "https://acme-staging-v02.api.letsencrypt.org/directory",
		Auth:                         []AuthMode{AuthStatic, AuthPrivacyPass},
		StaticTokens:                 []Secret{tokenA, tokenB},
		KeyDir:                       "/data/keys",
		KeyRotation:                  72 * time.Hour,
		KeyMirror:                    "https://raw.githubusercontent.com/example/keys/main/relay.json",
		SpentMax:                     1000,
		PoWBits:                      0,
		IssuancePerDay:               0,
		BatchMax:                     253,
		UnsafeAllowMissingSpentStore: true,
		UnsafeKeyReset:               true,
		MaxTunnelBytes:               1 << 20,
		TunnelLifetime:               2 * time.Minute,
		IdleTimeout:                  30 * time.Second,
		HeaderTimeout:                5 * time.Second,
		DialTimeout:                  1500 * time.Millisecond,
		MaxTunnelsPerClient:          4,
		MaxDials:                     32,
		MaxTunnels:                   128,
		SelfAddrs:                    prefixes(t, "203.0.113.7/32", "2001:db8::1/128", "198.51.100.9/32"),
		DenyCIDRs:                    prefixes(t, "198.51.100.0/24", "2001:db8:1::/48", "10.0.0.0/8"),
		AllowCIDRs:                   prefixes(t, "127.0.0.1/32", "::1/128", "10.1.0.0/16", "192.168.7.0/24", "fd00:1234::/32"),
		MetricsAddr:                  "127.0.0.1:9090",
		LogLevel:                     LogDebug,
		LogFormat:                    LogJSON,
		ShutdownTimeout:              5 * time.Second,
	}
	warnings := got.Warnings
	got.Warnings = nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("config:\n got %#v\nwant %#v", got, want)
	}
	// Proof of work and the issuance limit are both off, both recovery settings are on, and an
	// allow list is set.
	if len(warnings) != 4 || !strings.Contains(warnings[0], "tokens are free") ||
		!strings.HasPrefix(warnings[1], "RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE is on: ") ||
		!strings.HasPrefix(warnings[2], "RELAY_UNSAFE_KEY_RESET is on: ") ||
		!strings.Contains(warnings[3], "RELAY_ALLOW_CIDRS") {
		t.Errorf("warnings = %q, want free tokens, the two recovery settings and RELAY_ALLOW_CIDRS", warnings)
	}
	if got := got.StaticTokenValues(); !slices.Equal(got, []string{tokenA, tokenB}) {
		t.Errorf("StaticTokenValues = %d tokens, want tokenA and tokenB", len(got))
	}
}

// TestVarsMatchLoad keeps Vars, which UnknownVars and the docs test rely on, equal to the set
// of variables Load reads.
func TestVarsMatchLoad(t *testing.T) {
	var asked []string
	_, _ = Load(func(name string) string {
		if !slices.Contains(asked, name) {
			asked = append(asked, name)
		}
		return base[name]
	})
	a, b := slices.Sorted(slices.Values(asked)), slices.Sorted(slices.Values(Vars))
	if !slices.Equal(a, b) {
		t.Errorf("Load reads %v\nVars has  %v", a, b)
	}
	if len(slices.Compact(b)) != len(Vars) {
		t.Error("Vars has a duplicate")
	}
}

func TestValid(t *testing.T) {
	tests := []struct {
		name  string
		env   env
		check func(*testing.T, *Config)
	}{
		{"cert files", base.with("RELAY_ACME", "", "RELAY_TLS_CERT_FILE", "c.pem", "RELAY_TLS_KEY_FILE", "k.pem"),
			func(t *testing.T, c *Config) {
				if c.ACME || c.TLSCertFile != "c.pem" || c.TLSKeyFile != "k.pem" {
					t.Errorf("TLS = %v %q %q", c.ACME, c.TLSCertFile, c.TLSKeyFile)
				}
			}},
		{"plaintext and none on loopback need no name", env{"RELAY_UNSAFE_PLAINTEXT": "1", "RELAY_AUTH": "none", "RELAY_ALLOW_UNAUTHENTICATED": "True", "RELAY_LISTEN_ADDR": "127.0.0.1:0"},
			func(t *testing.T, c *Config) {
				if !c.UnsafePlaintext || c.PublicName != "" || !c.HasAuth(AuthNone) || !c.AllowUnauthenticated || len(c.Warnings) != 2 {
					t.Errorf("plaintext = %v, name %q, auth = %v, warnings %q", c.UnsafePlaintext, c.PublicName, c.Auth, c.Warnings)
				}
			}},
		{"plaintext with privacypass on IPv6 loopback", env{"RELAY_UNSAFE_PLAINTEXT": "true", "RELAY_PUBLIC_NAME": "relay.test", "RELAY_LISTEN_ADDR": "[::1]:8080"},
			func(t *testing.T, c *Config) {
				if !c.UnsafePlaintext || !c.HasAuth(AuthPrivacyPass) || len(c.Warnings) != 1 {
					t.Errorf("plaintext = %v, auth = %v, warnings %q", c.UnsafePlaintext, c.Auth, c.Warnings)
				}
			}},
		{"none with TLS on localhost", base.with("RELAY_AUTH", "none", "RELAY_STATIC_TOKENS", "", "RELAY_ALLOW_UNAUTHENTICATED", "true", "RELAY_LISTEN_ADDR", "LocalHost:8443"),
			func(t *testing.T, c *Config) {
				if !c.HasAuth(AuthNone) || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "open proxy") {
					t.Errorf("auth = %v, warnings %q", c.Auth, c.Warnings)
				}
			}},
		{"plaintext and none on every interface with the override", local.with("RELAY_LISTEN_ADDR", ":8080", "RELAY_UNSAFE_PUBLIC_LISTENER", "true"),
			func(t *testing.T, c *Config) {
				if !c.UnsafePublicListener || len(c.Warnings) != 3 ||
					!strings.Contains(c.Warnings[2], "RELAY_UNSAFE_PUBLIC_LISTENER is on: RELAY_UNSAFE_PLAINTEXT and RELAY_AUTH=none") {
					t.Errorf("override = %v, warnings %q", c.UnsafePublicListener, c.Warnings)
				}
			}},
		{"the override without a use", base.with("RELAY_UNSAFE_PUBLIC_LISTENER", "true"),
			func(t *testing.T, c *Config) {
				if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "has no effect") {
					t.Errorf("warnings %q", c.Warnings)
				}
			}},
		{"the override on loopback", local.with("RELAY_UNSAFE_PUBLIC_LISTENER", "true"),
			func(t *testing.T, c *Config) {
				if len(c.Warnings) != 3 || !strings.Contains(c.Warnings[2], "has no effect") {
					t.Errorf("warnings %q", c.Warnings)
				}
			}},
		{"free tokens give a warning", env{"RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_ACME": "true", "RELAY_POW_BITS": "0", "RELAY_ISSUANCE_PER_DAY": "0"},
			func(t *testing.T, c *Config) {
				if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "RELAY_POW_BITS=0 and RELAY_ISSUANCE_PER_DAY=0") {
					t.Errorf("warnings %q", c.Warnings)
				}
			}},
		{"proof of work off alone gives none", env{"RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_ACME": "true", "RELAY_POW_BITS": "0"},
			func(t *testing.T, c *Config) {
				if len(c.Warnings) != 0 {
					t.Errorf("warnings %q", c.Warnings)
				}
			}},
		{"free tokens without privacypass give none", base.with("RELAY_POW_BITS", "0", "RELAY_ISSUANCE_PER_DAY", "0"),
			func(t *testing.T, c *Config) {
				if len(c.Warnings) != 0 {
					t.Errorf("warnings %q", c.Warnings)
				}
			}},
		{"a name with a trailing dot", base.with("RELAY_PUBLIC_NAME", "Relay.Example.COM."),
			func(t *testing.T, c *Config) {
				if c.PublicName != "relay.example.com" {
					t.Errorf("PublicName = %q", c.PublicName)
				}
			}},
		{"the shortest duration", base.with("RELAY_DIAL_TIMEOUT", "1ms", "RELAY_IDLE_TIMEOUT", "1000us"),
			func(t *testing.T, c *Config) {
				if c.DialTimeout != time.Millisecond || c.IdleTimeout != time.Millisecond {
					t.Errorf("got %s %s", c.DialTimeout, c.IdleTimeout)
				}
			}},
		{"tunnel bytes above 32 bits", base.with("RELAY_MAX_TUNNEL_BYTES", "9223372036854775807"),
			func(t *testing.T, c *Config) {
				if c.MaxTunnelBytes != 1<<63-1 {
					t.Errorf("MaxTunnelBytes = %d", c.MaxTunnelBytes)
				}
			}},
		{"metrics next to a listener on port zero", base.with("RELAY_LISTEN_ADDR", "127.0.0.1:0", "RELAY_METRICS_ADDR", "127.0.0.1:9090"),
			func(t *testing.T, c *Config) {
				if c.MetricsAddr != "127.0.0.1:9090" {
					t.Errorf("MetricsAddr = %q", c.MetricsAddr)
				}
			}},
		{"allow list at the edges of the test ranges", base.with("RELAY_ALLOW_CIDRS", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,::1/128"),
			func(t *testing.T, c *Config) {
				if len(c.AllowCIDRs) != 7 || len(c.Warnings) != 1 {
					t.Errorf("AllowCIDRs = %v, warnings %q", c.AllowCIDRs, c.Warnings)
				}
			}},
		{"static cert files without a name", env{"RELAY_TLS_CERT_FILE": "c", "RELAY_TLS_KEY_FILE": "k", "RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": tokenA},
			func(t *testing.T, c *Config) {
				if c.PublicName != "" {
					t.Errorf("PublicName = %q", c.PublicName)
				}
			}},
		{"single label name", base.with("RELAY_PUBLIC_NAME", "localhost"),
			func(t *testing.T, c *Config) {
				if c.PublicName != "localhost" {
					t.Errorf("PublicName = %q", c.PublicName)
				}
			}},
		{"metrics on localhost names", base.with("RELAY_METRICS_ADDR", "localhost:9090"),
			func(t *testing.T, c *Config) {
				if c.MetricsAddr != "localhost:9090" || len(c.Warnings) != 0 {
					t.Errorf("MetricsAddr = %q, warnings %q", c.MetricsAddr, c.Warnings)
				}
			}},
		{"metrics on IPv6 loopback", base.with("RELAY_METRICS_ADDR", "[::1]:9090"),
			func(t *testing.T, c *Config) {
				if c.MetricsAddr != "[::1]:9090" {
					t.Errorf("MetricsAddr = %q", c.MetricsAddr)
				}
			}},
		{"public metrics with the explicit flag", base.with("RELAY_METRICS_ADDR", ":9090", "RELAY_METRICS_ALLOW_PUBLIC", "true"),
			func(t *testing.T, c *Config) {
				if c.MetricsAddr != ":9090" || !c.MetricsAllowPublic || len(c.Warnings) != 1 {
					t.Errorf("MetricsAddr = %q, warnings %q", c.MetricsAddr, c.Warnings)
				}
			}},
		{"tokens set but static off", env{"RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_ACME": "true", "RELAY_STATIC_TOKENS": "short", "RELAY_STATIC_TOKENS_FILE": "/does/not/exist"},
			func(t *testing.T, c *Config) {
				if len(c.StaticTokens) != 0 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "not used") {
					t.Errorf("tokens %d, warnings %q", len(c.StaticTokens), c.Warnings)
				}
			}},
		{"whitespace only counts as unset", base.with("RELAY_POW_BITS", "  ", "RELAY_LOG", "\t"),
			func(t *testing.T, c *Config) {
				if c.PoWBits != 22 || c.LogLevel != LogOff {
					t.Errorf("PoWBits %d, LogLevel %q", c.PoWBits, c.LogLevel)
				}
			}},
		{"limits at their edges", base.with("RELAY_POW_BITS", "32", "RELAY_BATCH_MAX", "1", "RELAY_SPENT_MAX", "1", "RELAY_KEY_ROTATION", "72h0m0s"),
			func(t *testing.T, c *Config) {
				if c.PoWBits != 32 || c.BatchMax != 1 || c.SpentMax != 1 || c.KeyRotation != MinKeyRotation {
					t.Errorf("got %d %d %d %s", c.PoWBits, c.BatchMax, c.SpentMax, c.KeyRotation)
				}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t, mustLoad(t, tt.env))
		})
	}
}

func TestInvalid(t *testing.T) {
	long := strings.Repeat("a", 64)
	tests := []struct {
		name    string
		env     env
		wantVar string
		wantMsg string // a part of the message
	}{
		// Listener and name.
		{"listen addr without port", base.with("RELAY_LISTEN_ADDR", "0.0.0.0"), "RELAY_LISTEN_ADDR", "is not host:port"},
		{"listen addr with a named port", base.with("RELAY_LISTEN_ADDR", ":https"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr port too big", base.with("RELAY_LISTEN_ADDR", ":65536"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr is a URL", base.with("RELAY_LISTEN_ADDR", "https://relay.example.com:443"), "RELAY_LISTEN_ADDR", "is not host:port"},
		{"listen addr port with a plus sign", base.with("RELAY_LISTEN_ADDR", ":+443"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr port minus zero", base.with("RELAY_LISTEN_ADDR", ":-0"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr port with a space", base.with("RELAY_LISTEN_ADDR", ": 443"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr without a port number", base.with("RELAY_LISTEN_ADDR", "127.0.0.1:"), "RELAY_LISTEN_ADDR", "port"},
		{"listen addr host with a space", base.with("RELAY_LISTEN_ADDR", "my host:443"), "RELAY_LISTEN_ADDR", "has a host that is not an address or a name"},
		{"listen addr host with a path", base.with("RELAY_LISTEN_ADDR", "relay.example.com/x:443"), "RELAY_LISTEN_ADDR", "has a host that is not an address or a name"},
		{"listen addr host with a line break", base.with("RELAY_LISTEN_ADDR", "127.0.0.1\r\nX:443"), "RELAY_LISTEN_ADDR", "has a host that is not an address or a name"},
		{"listen addr host with a NUL", base.with("RELAY_LISTEN_ADDR", "a\x00b:443"), "RELAY_LISTEN_ADDR", "has a host that is not an address or a name"},
		{"public name is only a dot", base.with("RELAY_PUBLIC_NAME", "."), "RELAY_PUBLIC_NAME", `"." is not a DNS name`},
		{"public name is only a dot, static with cert files", env{"RELAY_TLS_CERT_FILE": "c", "RELAY_TLS_KEY_FILE": "k", "RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": tokenA, "RELAY_PUBLIC_NAME": " . "}, "RELAY_PUBLIC_NAME", `"." is not a DNS name`},
		{"public name is two dots", base.with("RELAY_PUBLIC_NAME", ".."), "RELAY_PUBLIC_NAME", "label"},
		{"public name is a URL", base.with("RELAY_PUBLIC_NAME", "https://relay.example.com"), "RELAY_PUBLIC_NAME", "not a DNS name"},
		{"public name has a port", base.with("RELAY_PUBLIC_NAME", "relay.example.com:443"), "RELAY_PUBLIC_NAME", "not a DNS name"},
		{"public name is an IPv4 address", base.with("RELAY_PUBLIC_NAME", "203.0.113.7"), "RELAY_PUBLIC_NAME", "IP address"},
		{"public name is an IPv6 address", base.with("RELAY_PUBLIC_NAME", "2001:db8::1"), "RELAY_PUBLIC_NAME", "IP address"},
		{"public name has an underscore", base.with("RELAY_PUBLIC_NAME", "my_relay.example.com"), "RELAY_PUBLIC_NAME", "not a DNS name"},
		{"public name has an empty label", base.with("RELAY_PUBLIC_NAME", "relay..example.com"), "RELAY_PUBLIC_NAME", "label"},
		{"public name label starts with a hyphen", base.with("RELAY_PUBLIC_NAME", "-relay.example.com"), "RELAY_PUBLIC_NAME", "hyphen"},
		{"public name label too long", base.with("RELAY_PUBLIC_NAME", long+".example.com"), "RELAY_PUBLIC_NAME", "63"},
		{"public name too long", base.with("RELAY_PUBLIC_NAME", strings.Repeat("a.", 127)+"com"), "RELAY_PUBLIC_NAME", "253"},
		{"public name is a wildcard", base.with("RELAY_PUBLIC_NAME", "*.example.com"), "RELAY_PUBLIC_NAME", "not a DNS name"},
		{"privacypass without a name", env{"RELAY_TLS_CERT_FILE": "c", "RELAY_TLS_KEY_FILE": "k"}, "RELAY_PUBLIC_NAME", "privacypass"},
		{"ACME without a name", base.with("RELAY_PUBLIC_NAME", ""), "RELAY_PUBLIC_NAME", "RELAY_ACME"},

		// TLS.
		{"no TLS source", base.with("RELAY_ACME", ""), "RELAY_ACME", "no TLS source"},
		{"ACME explicitly off and nothing else", base.with("RELAY_ACME", "false"), "RELAY_ACME", "no TLS source"},
		{"cert without key", base.with("RELAY_ACME", "", "RELAY_TLS_CERT_FILE", "c.pem"), "RELAY_TLS_KEY_FILE", "required"},
		{"key without cert", base.with("RELAY_ACME", "", "RELAY_TLS_KEY_FILE", "k.pem"), "RELAY_TLS_CERT_FILE", "required"},
		{"ACME and cert files", base.with("RELAY_TLS_CERT_FILE", "c.pem", "RELAY_TLS_KEY_FILE", "k.pem"), "RELAY_ACME", "Pick one"},
		{"plaintext and ACME", base.with("RELAY_UNSAFE_PLAINTEXT", "true"), "RELAY_UNSAFE_PLAINTEXT", "Pick one"},
		{"plaintext and cert files", base.with("RELAY_ACME", "", "RELAY_UNSAFE_PLAINTEXT", "true", "RELAY_TLS_CERT_FILE", "c.pem", "RELAY_TLS_KEY_FILE", "k.pem"), "RELAY_UNSAFE_PLAINTEXT", "Pick one"},
		{"plaintext with static tokens, even on loopback", env{"RELAY_UNSAFE_PLAINTEXT": "true", "RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": tokenA, "RELAY_LISTEN_ADDR": "127.0.0.1:8080"}, "RELAY_UNSAFE_PLAINTEXT", "RELAY_AUTH=static"},
		{"plaintext with static tokens and the override", env{"RELAY_UNSAFE_PLAINTEXT": "true", "RELAY_AUTH": "static,privacypass", "RELAY_PUBLIC_NAME": "relay.test", "RELAY_STATIC_TOKENS": tokenA, "RELAY_LISTEN_ADDR": ":8080", "RELAY_UNSAFE_PUBLIC_LISTENER": "true"}, "RELAY_UNSAFE_PLAINTEXT", "RELAY_AUTH=static"},
		{"plaintext on the default listener", local.with("RELAY_LISTEN_ADDR", "", "RELAY_AUTH", "", "RELAY_ALLOW_UNAUTHENTICATED", "", "RELAY_PUBLIC_NAME", "relay.test"), "RELAY_LISTEN_ADDR", `":443" is not a loopback address, as needed with RELAY_UNSAFE_PLAINTEXT.`},
		{"plaintext on every interface", local.with("RELAY_LISTEN_ADDR", "0.0.0.0:8080"), "RELAY_LISTEN_ADDR", "as needed with RELAY_UNSAFE_PLAINTEXT and RELAY_AUTH=none"},
		{"plaintext on a private address", local.with("RELAY_LISTEN_ADDR", "192.168.1.10:8080"), "RELAY_LISTEN_ADDR", "RELAY_UNSAFE_PUBLIC_LISTENER=true"},
		{"plaintext on a host name", local.with("RELAY_LISTEN_ADDR", "relay.internal:8080"), "RELAY_LISTEN_ADDR", "not a loopback address"},
		{"plaintext on a name that only starts with localhost", local.with("RELAY_LISTEN_ADDR", "localhost.example.com:8080"), "RELAY_LISTEN_ADDR", "not a loopback address"},
		{"plaintext with the override off", local.with("RELAY_LISTEN_ADDR", ":8080", "RELAY_UNSAFE_PUBLIC_LISTENER", "false"), "RELAY_LISTEN_ADDR", "not a loopback address"},
		{"override bool", local.with("RELAY_LISTEN_ADDR", ":8080", "RELAY_UNSAFE_PUBLIC_LISTENER", "yes"), "RELAY_UNSAFE_PUBLIC_LISTENER", "boolean"},
		{"ACME email is not an address", base.with("RELAY_ACME_EMAIL", "ops"), "RELAY_ACME_EMAIL", "email"},
		{"ACME email with a display name", base.with("RELAY_ACME_EMAIL", "Ops <ops@example.com>"), "RELAY_ACME_EMAIL", "email"},
		{"ACME directory over http", base.with("RELAY_ACME_DIRECTORY_URL", "http://acme.example.com/dir"), "RELAY_ACME_DIRECTORY_URL", "https://"},
		{"ACME directory without a host", base.with("RELAY_ACME_DIRECTORY_URL", "https:///dir"), "RELAY_ACME_DIRECTORY_URL", "no host"},
		{"ACME directory that does not parse", base.with("RELAY_ACME_DIRECTORY_URL", "https://exa mple.com/%zz"), "RELAY_ACME_DIRECTORY_URL", "not a URL"},
		{"ACME directory over http with a password", base.with("RELAY_ACME_DIRECTORY_URL", "http://user:hunter2@example.com/x"), "RELAY_ACME_DIRECTORY_URL", "user name or password"},
		{"ACME bool is yes", base.with("RELAY_ACME", "yes"), "RELAY_ACME", "boolean"},
		{"plaintext bool is on", base.with("RELAY_UNSAFE_PLAINTEXT", "on"), "RELAY_UNSAFE_PLAINTEXT", "boolean"},

		// Authentication.
		{"unknown auth mode", base.with("RELAY_AUTH", "static,token"), "RELAY_AUTH", "not one of"},
		{"duplicate auth mode", base.with("RELAY_AUTH", "static,STATIC"), "RELAY_AUTH", "twice"},
		{"empty auth entry", base.with("RELAY_AUTH", "static,"), "RELAY_AUTH", "entry 2 is empty"},
		{"auth is only commas", base.with("RELAY_AUTH", ","), "RELAY_AUTH", "empty"},
		{"none without the flag", base.with("RELAY_AUTH", "none"), "RELAY_AUTH", "RELAY_ALLOW_UNAUTHENTICATED"},
		{"none with the flag off", base.with("RELAY_AUTH", "none", "RELAY_ALLOW_UNAUTHENTICATED", "false"), "RELAY_AUTH", "RELAY_ALLOW_UNAUTHENTICATED"},
		{"none with another mode", base.with("RELAY_AUTH", "none,static", "RELAY_ALLOW_UNAUTHENTICATED", "true"), "RELAY_AUTH", "combined"},
		{"static without a token", base.with("RELAY_STATIC_TOKENS", ""), "RELAY_STATIC_TOKENS", "no token is set"},
		{"static token too short", base.with("RELAY_STATIC_TOKENS", strings.Repeat("s", 31)), "RELAY_STATIC_TOKENS", "token 1 is shorter than 32"},
		{"second static token too short", base.with("RELAY_STATIC_TOKENS", tokenA+",hunter2hunter2"), "RELAY_STATIC_TOKENS", "token 2 is shorter than 32"},
		{"static token too long", base.with("RELAY_STATIC_TOKENS", strings.Repeat("s", 513)), "RELAY_STATIC_TOKENS", "longer than 512"},
		{"static token with a space", base.with("RELAY_STATIC_TOKENS", strings.Repeat("s", 20)+" "+strings.Repeat("s", 20)), "RELAY_STATIC_TOKENS", "not allowed"},
		{"static token with a quote", base.with("RELAY_STATIC_TOKENS", `"`+strings.Repeat("s", 40)+`"`), "RELAY_STATIC_TOKENS", "not allowed"},
		{"static token with padding inside", base.with("RELAY_STATIC_TOKENS", strings.Repeat("s", 20)+"="+strings.Repeat("s", 20)), "RELAY_STATIC_TOKENS", "not allowed"},
		{"static token of only padding", base.with("RELAY_STATIC_TOKENS", strings.Repeat("=", 40)), "RELAY_STATIC_TOKENS", "not allowed"},
		{"static token that is not ASCII", base.with("RELAY_STATIC_TOKENS", strings.Repeat("é", 32)), "RELAY_STATIC_TOKENS", "not allowed"},
		{"empty static token entry", base.with("RELAY_STATIC_TOKENS", tokenA+",,"+tokenB), "RELAY_STATIC_TOKENS", "token 2 is empty"},
		{"tokens file missing", base.with("RELAY_STATIC_TOKENS", "", "RELAY_STATIC_TOKENS_FILE", "/does/not/exist/tokens"), "RELAY_STATIC_TOKENS_FILE", "cannot open"},
		{"allow unauthenticated bool", base.with("RELAY_ALLOW_UNAUTHENTICATED", "2"), "RELAY_ALLOW_UNAUTHENTICATED", "boolean"},
		{"allow unauthenticated bool with none", local.with("RELAY_ALLOW_UNAUTHENTICATED", "yes"), "RELAY_ALLOW_UNAUTHENTICATED", "boolean"},
		{"none with TLS on the default listener", base.with("RELAY_AUTH", "none", "RELAY_STATIC_TOKENS", "", "RELAY_ALLOW_UNAUTHENTICATED", "true"), "RELAY_LISTEN_ADDR", `":443" is not a loopback address, as needed with RELAY_AUTH=none.`},
		{"none with TLS on a public address", base.with("RELAY_AUTH", "none", "RELAY_STATIC_TOKENS", "", "RELAY_ALLOW_UNAUTHENTICATED", "true", "RELAY_LISTEN_ADDR", "203.0.113.7:443"), "RELAY_LISTEN_ADDR", "not a loopback address"},

		// Privacy Pass.
		{"rotation shorter than 72h", base.with("RELAY_KEY_ROTATION", "71h59m"), "RELAY_KEY_ROTATION", "72h"},
		{"rotation without a unit", base.with("RELAY_KEY_ROTATION", "720"), "RELAY_KEY_ROTATION", "not a duration"},
		{"rotation in days", base.with("RELAY_KEY_ROTATION", "30d"), "RELAY_KEY_ROTATION", "720h"},
		{"rotation negative", base.with("RELAY_KEY_ROTATION", "-720h"), "RELAY_KEY_ROTATION", "too short"},
		{"mirror over http", base.with("RELAY_KEY_MIRROR", "http://example.com/keys.json"), "RELAY_KEY_MIRROR", "https://"},
		{"mirror is a bare host", base.with("RELAY_KEY_MIRROR", "example.com/keys.json"), "RELAY_KEY_MIRROR", "https://"},
		{"mirror with a password", base.with("RELAY_KEY_MIRROR", "https://user:hunter2@example.com/keys.json"), "RELAY_KEY_MIRROR", "user name or password"},
		{"spent max zero", base.with("RELAY_SPENT_MAX", "0"), "RELAY_SPENT_MAX", "too small"},
		{"spent max not a number", base.with("RELAY_SPENT_MAX", "50M"), "RELAY_SPENT_MAX", "whole number"},
		{"spent max overflows", base.with("RELAY_SPENT_MAX", "99999999999999999999999"), "RELAY_SPENT_MAX", "whole number"},
		{"PoW bits too many", base.with("RELAY_POW_BITS", "33"), "RELAY_POW_BITS", "0 to 32"},
		{"PoW bits negative", base.with("RELAY_POW_BITS", "-1"), "RELAY_POW_BITS", "0 to 32"},
		{"PoW bits fractional", base.with("RELAY_POW_BITS", "22.5"), "RELAY_POW_BITS", "whole number"},
		{"issuance negative", base.with("RELAY_ISSUANCE_PER_DAY", "-1"), "RELAY_ISSUANCE_PER_DAY", "0 to 1073741824"},
		{"issuance over the issuer's limit", base.with("RELAY_ISSUANCE_PER_DAY", "1073741825"), "RELAY_ISSUANCE_PER_DAY", "0 to 1073741824"},
		{"batch max zero", base.with("RELAY_BATCH_MAX", "0"), "RELAY_BATCH_MAX", "1 to 253"},
		{"batch max over the issuer's limit", base.with("RELAY_BATCH_MAX", "254"), "RELAY_BATCH_MAX", "1 to 253"},
		{"rotation not in whole seconds", base.with("RELAY_KEY_ROTATION", "72h0m0.5s"), "RELAY_KEY_ROTATION", "whole number of seconds"},

		// Tunnel limits.
		{"tunnel bytes zero", base.with("RELAY_MAX_TUNNEL_BYTES", "0"), "RELAY_MAX_TUNNEL_BYTES", "too small"},
		{"tunnel bytes with a unit", base.with("RELAY_MAX_TUNNEL_BYTES", "16MiB"), "RELAY_MAX_TUNNEL_BYTES", "whole number"},
		{"tunnel bytes negative", base.with("RELAY_MAX_TUNNEL_BYTES", "-1"), "RELAY_MAX_TUNNEL_BYTES", "too small"},
		{"tunnel bytes overflow", base.with("RELAY_MAX_TUNNEL_BYTES", "9223372036854775808"), "RELAY_MAX_TUNNEL_BYTES", "whole number"},
		{"tunnel lifetime zero", base.with("RELAY_TUNNEL_LIFETIME", "0s"), "RELAY_TUNNEL_LIFETIME", "greater than zero"},
		{"dial timeout under a millisecond", base.with("RELAY_DIAL_TIMEOUT", "500us"), "RELAY_DIAL_TIMEOUT", `"500us" is too short (the shortest value is 1ms)`},
		{"idle timeout of a nanosecond", base.with("RELAY_IDLE_TIMEOUT", "1ns"), "RELAY_IDLE_TIMEOUT", "the shortest value is 1ms"},
		{"tunnel lifetime without a unit", base.with("RELAY_TUNNEL_LIFETIME", "60"), "RELAY_TUNNEL_LIFETIME", "1m0s"},
		{"idle timeout negative", base.with("RELAY_IDLE_TIMEOUT", "-15s"), "RELAY_IDLE_TIMEOUT", "greater than zero"},
		{"header timeout junk", base.with("RELAY_HEADER_TIMEOUT", "soon"), "RELAY_HEADER_TIMEOUT", "not a duration"},
		{"dial timeout zero", base.with("RELAY_DIAL_TIMEOUT", "0"), "RELAY_DIAL_TIMEOUT", "greater than zero"},
		{"tunnels per client zero", base.with("RELAY_MAX_TUNNELS_PER_CLIENT", "0"), "RELAY_MAX_TUNNELS_PER_CLIENT", "too small"},
		{"max dials zero", base.with("RELAY_MAX_DIALS", "0"), "RELAY_MAX_DIALS", "too small"},
		{"max tunnels negative", base.with("RELAY_MAX_TUNNELS", "-4096"), "RELAY_MAX_TUNNELS", "too small"},
		{"shutdown timeout zero", base.with("RELAY_SHUTDOWN_TIMEOUT", "0s"), "RELAY_SHUTDOWN_TIMEOUT", "greater than zero"},

		// Destination rules.
		{"self addr is a name", base.with("RELAY_SELF_ADDRS", "relay.example.com"), "RELAY_SELF_ADDRS", "entry 1"},
		{"self addr with a zone", base.with("RELAY_SELF_ADDRS", "fe80::1%eth0"), "RELAY_SELF_ADDRS", "entry 1"},
		{"second self addr is bad", base.with("RELAY_SELF_ADDRS", "203.0.113.7,203.0.113"), "RELAY_SELF_ADDRS", "entry 2"},
		{"proxy protocol from a name", base.with("RELAY_PROXY_PROTOCOL_FROM", "caddy"), "RELAY_PROXY_PROTOCOL_FROM", "entry 1"},
		{"proxy protocol from everyone", base.with("RELAY_PROXY_PROTOCOL_FROM", "127.0.0.1,0.0.0.0/0"), "RELAY_PROXY_PROTOCOL_FROM", "wider than"},
		{"proxy protocol from every IPv6 address", base.with("RELAY_PROXY_PROTOCOL_FROM", "::/0"), "RELAY_PROXY_PROTOCOL_FROM", "wider than"},
		{"proxy protocol from every mapped address", base.with("RELAY_PROXY_PROTOCOL_FROM", "::ffff:0.0.0.0/96"), "RELAY_PROXY_PROTOCOL_FROM", "wider than"},
		{"proxy protocol from two halves of everyone", base.with("RELAY_PROXY_PROTOCOL_FROM", "0.0.0.0/1,128.0.0.0/1"), "RELAY_PROXY_PROTOCOL_FROM", "wider than /8"},
		{"proxy protocol from a wide IPv6 prefix", base.with("RELAY_PROXY_PROTOCOL_FROM", "2001:db8::/15"), "RELAY_PROXY_PROTOCOL_FROM", "wider than /16"},
		{"proxy protocol from IPv6 link-local", base.with("RELAY_PROXY_PROTOCOL_FROM", "fe80::/64"), "RELAY_PROXY_PROTOCOL_FROM", "link-local"},
		{"proxy protocol from IPv4 link-local", base.with("RELAY_PROXY_PROTOCOL_FROM", "169.254.0.1"), "RELAY_PROXY_PROTOCOL_FROM", "link-local"},
		{"deny CIDR with too many bits", base.with("RELAY_DENY_CIDRS", "10.0.0.0/33"), "RELAY_DENY_CIDRS", "entry 1"},
		{"deny CIDR list with a stray comma", base.with("RELAY_DENY_CIDRS", "10.0.0.0/8,,192.0.2.0/24"), "RELAY_DENY_CIDRS", "entry 2 is empty"},
		{"deny CIDR separated by spaces", base.with("RELAY_DENY_CIDRS", "10.0.0.0/8 192.0.2.0/24"), "RELAY_DENY_CIDRS", "entry 1"},
		{"allow CIDR junk", base.with("RELAY_ALLOW_CIDRS", "all"), "RELAY_ALLOW_CIDRS", "entry 1"},
		{"allow everything", base.with("RELAY_ALLOW_CIDRS", "0.0.0.0/0"), "RELAY_ALLOW_CIDRS", `"0.0.0.0/0" is not inside a loopback or private range`},
		{"allow everything over IPv6", base.with("RELAY_ALLOW_CIDRS", "::/0"), "RELAY_ALLOW_CIDRS", `"::/0" is not inside`},
		{"allow a public address", base.with("RELAY_ALLOW_CIDRS", "127.0.0.0/8,8.8.8.8"), "RELAY_ALLOW_CIDRS", `"8.8.8.8/32" is not inside`},
		{"allow a public IPv6 network", base.with("RELAY_ALLOW_CIDRS", "2001:db8::/32"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow wider than a private range", base.with("RELAY_ALLOW_CIDRS", "10.0.0.0/7"), "RELAY_ALLOW_CIDRS", `"10.0.0.0/7" is not inside`},
		{"allow wider than loopback", base.with("RELAY_ALLOW_CIDRS", "126.0.0.0/7"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow just outside 172.16/12", base.with("RELAY_ALLOW_CIDRS", "172.32.0.0/16"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow link-local", base.with("RELAY_ALLOW_CIDRS", "169.254.169.254"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow IPv6 link-local", base.with("RELAY_ALLOW_CIDRS", "fe80::/10"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow the IPv4-mapped space", base.with("RELAY_ALLOW_CIDRS", "::ffff:0:0/96"), "RELAY_ALLOW_CIDRS", `"0.0.0.0/0" is not inside`},
		{"allow a mapped range too wide to unmap", base.with("RELAY_ALLOW_CIDRS", "::ffff:0:0/90"), "RELAY_ALLOW_CIDRS", "not inside"},
		{"allow the reserved range", base.with("RELAY_ALLOW_CIDRS", "240.0.0.0/4"), "RELAY_ALLOW_CIDRS", "not inside"},

		// Metrics and logging.
		{"metrics on every interface", base.with("RELAY_METRICS_ADDR", ":9090"), "RELAY_METRICS_ADDR", "RELAY_METRICS_ALLOW_PUBLIC"},
		{"metrics on a public address", base.with("RELAY_METRICS_ADDR", "203.0.113.7:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics on a host name", base.with("RELAY_METRICS_ADDR", "metrics.internal:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics on the unspecified address", base.with("RELAY_METRICS_ADDR", "0.0.0.0:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics without a port", base.with("RELAY_METRICS_ADDR", "127.0.0.1"), "RELAY_METRICS_ADDR", "host:port"},
		{"metrics on port zero", base.with("RELAY_METRICS_ADDR", "127.0.0.1:0"), "RELAY_METRICS_ADDR", "1 to 65535"},
		{"metrics on the listener's port", base.with("RELAY_METRICS_ADDR", "127.0.0.1:443"), "RELAY_METRICS_ADDR", "uses the port of RELAY_LISTEN_ADDR"},
		{"metrics on the listener's address", base.with("RELAY_LISTEN_ADDR", "[::1]:8443", "RELAY_METRICS_ADDR", "[::1]:8443"), "RELAY_METRICS_ADDR", "uses the port of RELAY_LISTEN_ADDR"},
		{"public metrics on the listener's port", base.with("RELAY_LISTEN_ADDR", ":8443", "RELAY_METRICS_ADDR", ":08443", "RELAY_METRICS_ALLOW_PUBLIC", "true"), "RELAY_METRICS_ADDR", "uses the port of RELAY_LISTEN_ADDR"},
		{"metrics allow public bool", base.with("RELAY_METRICS_ALLOW_PUBLIC", "maybe"), "RELAY_METRICS_ALLOW_PUBLIC", "boolean"},
		{"log level", base.with("RELAY_LOG", "warn"), "RELAY_LOG", "off, error, info, debug"},
		{"log level true", base.with("RELAY_LOG", "true"), "RELAY_LOG", "not one of"},
		{"log format", base.with("RELAY_LOG_FORMAT", "logfmt"), "RELAY_LOG_FORMAT", "text, json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(tt.env.getenv)
			if err == nil {
				t.Fatalf("Load accepted it: %+v", c)
			}
			if c != nil {
				t.Error("Load returned a Config with an error")
			}
			got := problems(t, err)
			if len(got) != 1 {
				t.Fatalf("want one problem, got %d: %v", len(got), err)
			}
			if got[0].Var != tt.wantVar || !strings.Contains(got[0].Msg, tt.wantMsg) {
				t.Errorf("got %q, want %s with %q", got[0], tt.wantVar, tt.wantMsg)
			}
			if !strings.HasPrefix(err.Error(), tt.wantVar+": ") {
				t.Errorf("the error does not start with the variable: %q", err)
			}
		})
	}
}

func TestReportsEveryProblem(t *testing.T) {
	_, err := Load(env{
		"RELAY_LISTEN_ADDR":      "443",
		"RELAY_AUTH":             "static,privacypass",
		"RELAY_STATIC_TOKENS":    "short,alsoshort",
		"RELAY_KEY_ROTATION":     "1h",
		"RELAY_POW_BITS":         "64",
		"RELAY_SELF_ADDRS":       "here",
		"RELAY_METRICS_ADDR":     ":9090",
		"RELAY_LOG":              "verbose",
		"RELAY_SHUTDOWN_TIMEOUT": "never",
	}.getenv)
	var got []string
	for _, p := range problems(t, err) {
		got = append(got, p.Var)
	}
	want := []string{
		"RELAY_LISTEN_ADDR",
		"RELAY_ACME",          // no TLS source
		"RELAY_PUBLIC_NAME",   // privacypass needs it
		"RELAY_STATIC_TOKENS", // token 1
		"RELAY_STATIC_TOKENS", // token 2
		"RELAY_KEY_ROTATION",
		"RELAY_POW_BITS",
		"RELAY_SELF_ADDRS",
		"RELAY_METRICS_ADDR",
		"RELAY_LOG",
		"RELAY_SHUTDOWN_TIMEOUT",
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n got %v\nwant %v", got, want)
	}
	if lines := strings.Count(err.Error(), "\n") + 1; lines != len(want) {
		t.Errorf("the error has %d lines, want one per problem (%d):\n%v", lines, len(want), err)
	}
}

func TestInvalidNameIsReportedOnce(t *testing.T) {
	// A bad name must not also be reported as missing.
	_, err := Load(env{"RELAY_ACME": "true", "RELAY_PUBLIC_NAME": "relay_example"}.getenv)
	if got := problems(t, err); len(got) != 1 || got[0].Var != "RELAY_PUBLIC_NAME" {
		t.Errorf("problems = %v", err)
	}
}

func TestLongValuesAreCutInErrors(t *testing.T) {
	_, err := Load(base.with("RELAY_LOG", strings.Repeat("x", 5000)).getenv)
	if err == nil || len(err.Error()) > 200 {
		t.Errorf("error is %d bytes long", len(fmt.Sprint(err)))
	}
}

func TestTokensFile(t *testing.T) {
	write := func(t *testing.T, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "tokens")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fromFile := func(path string) env {
		return base.with("RELAY_STATIC_TOKENS", "", "RELAY_STATIC_TOKENS_FILE", path)
	}

	t.Run("comments, blank lines and CRLF", func(t *testing.T) {
		c := mustLoad(t, fromFile(write(t, "# first\r\n\r\n"+tokenA+"\r\n  # indented comment\n\t"+tokenB+"\n"+tokenA)))
		if got := c.StaticTokenValues(); !slices.Equal(got, []string{tokenA, tokenB}) {
			t.Errorf("got %d tokens", len(got))
		}
	})
	t.Run("file and variable together", func(t *testing.T) {
		c := mustLoad(t, base.with("RELAY_STATIC_TOKENS_FILE", write(t, tokenB+"\n")))
		if got := c.StaticTokenValues(); !slices.Equal(got, []string{tokenA, tokenB}) {
			t.Errorf("got %d tokens", len(got))
		}
	})
	t.Run("an empty file is fine next to the variable", func(t *testing.T) {
		c := mustLoad(t, base.with("RELAY_STATIC_TOKENS_FILE", write(t, "# none yet\n")))
		if len(c.StaticTokens) != 1 {
			t.Errorf("got %d tokens", len(c.StaticTokens))
		}
	})

	bad := []struct {
		name, content, want string
	}{
		{"no token", "# nothing here\n\n", "the file holds no token"},
		{"empty", "", "the file holds no token"},
		{"short token names its line", "# header\n" + tokenA + "\nhunter2\n", "line 3 is shorter than 32"},
		{"inline comment is not a comment", tokenA + " # mine\n", "line 1 has a character that is not allowed"},
		{"two bad lines", "short\n" + tokenA + "\nbad token with spaces in it, long enough\n", "line 1 is shorter"},
		{"too large", strings.Repeat(tokenA+"\n", 1<<20/len(tokenA)), "the file is larger than 1 MiB"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(fromFile(write(t, tt.content)).getenv)
			if err == nil || !strings.Contains(err.Error(), "RELAY_STATIC_TOKENS_FILE: "+tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}

	t.Run("a directory", func(t *testing.T) {
		_, err := Load(fromFile(t.TempDir()).getenv)
		if got := problems(t, err); len(got) != 1 || got[0].Var != "RELAY_STATIC_TOKENS_FILE" {
			t.Errorf("got %v", err)
		}
	})
}

// TestSecretsStayOutOfMessages checks the hard rule: no token, and no part of one, in any error
// or warning.
func TestSecretsStayOutOfMessages(t *testing.T) {
	// Every one of these is rejected for a different reason.
	secrets := []string{
		"Zq9Xw8Zq9Xw8", // too short
		"Zq9Xw8 Zq9Xw8 Zq9Xw8 Zq9Xw8 Zq9Xw8 Zq9Xw8", // spaces
		strings.Repeat("Z", 600),                    // too long
		`Zq9"Xw8"Zq9Xw8Zq9Xw8Zq9Xw8Zq9Xw8Zq9Xw8Zq9`, // quotes
		"Zq9äßöZq9äßöZq9äßöZq9äßöZq9äßöZq9äßö",      // not ASCII
	}
	file := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(file, []byte(strings.Join(secrets, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	leaks := func(t *testing.T, text string) {
		t.Helper()
		for _, s := range secrets {
			// Any 6 bytes of a secret count as a leak.
			for i := 0; i+6 <= len(s); i++ {
				if strings.Contains(text, s[i:i+6]) {
					t.Fatalf("message leaks part of a token: %q", text)
				}
			}
		}
	}

	_, err := Load(base.with(
		"RELAY_STATIC_TOKENS", strings.Join(secrets, ","),
		"RELAY_STATIC_TOKENS_FILE", file,
	).getenv)
	if got := problems(t, err); len(got) != 2*len(secrets) {
		t.Fatalf("want %d problems, got %d: %v", 2*len(secrets), len(got), err)
	}
	leaks(t, err.Error())

	// Static off: the tokens are ignored with a warning, and the warning stays clean too.
	c := mustLoad(t, env{
		"RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_ACME": "true",
		"RELAY_STATIC_TOKENS": strings.Join(secrets, ","),
	})
	leaks(t, strings.Join(c.Warnings, "\n"))

	// A token pasted into the variable that wants a path. No such file exists, and the
	// message must not show the "path".
	for _, s := range append(secrets, tokenA, "/etc/otus-relay/"+tokenB) {
		_, err := Load(base.with("RELAY_STATIC_TOKENS", "", "RELAY_STATIC_TOKENS_FILE", s).getenv)
		if got := problems(t, err); len(got) != 1 || got[0].Var != "RELAY_STATIC_TOKENS_FILE" ||
			!strings.Contains(got[0].Msg, "cannot open the file this variable names") {
			t.Fatalf("problems = %v", err)
		}
		leaks(t, err.Error())
		if strings.Contains(err.Error(), tokenA) || strings.Contains(err.Error(), tokenB[:12]) {
			t.Fatalf("message shows the path: %q", err)
		}
	}
}

// TestURLsStayOutOfMessages: a URL may hold a password or a token, so no URL problem repeats
// the value.
func TestURLsStayOutOfMessages(t *testing.T) {
	tests := []struct {
		value, want string
	}{
		{"http://alice:hunter2@example.com/x", "user name or password"}, // not the scheme problem
		{"https://alice:hunter2@example.com/x", "user name or password"},
		{"https://hunter2@example.com/x", "user name or password"},
		{"https://alice:hunter2@/x", "user name or password"},
		{"https://alice:hunter2@exa mple.com/x", "not a URL"},
		{"https://alice:hunter2@example.com/%zz", "not a URL"},
		{"alice:hunter2@example.com/x", "https://"}, // parses with the scheme "alice"
		{"//alice:hunter2@example.com/x", "user name or password"},
		{"http://example.com/x?token=hunter2", "https://"},
		{"https:///x?token=hunter2", "no host"},
	}
	for _, name := range []string{"RELAY_KEY_MIRROR", "RELAY_ACME_DIRECTORY_URL"} {
		for _, tt := range tests {
			_, err := Load(base.with(name, tt.value).getenv)
			got := problems(t, err)
			if len(got) != 1 || got[0].Var != name || !strings.Contains(got[0].Msg, tt.want) {
				t.Errorf("%s=%q: got %v, want %q", name, tt.value, err, tt.want)
				continue
			}
			for _, part := range []string{"hunter2", "alice", "example", "exa mple"} {
				if strings.Contains(got[0].Msg, part) {
					t.Errorf("%s=%q: the message repeats %q: %q", name, tt.value, part, got[0].Msg)
				}
			}
		}
	}
}

func TestSecretIsRedactedEverywhere(t *testing.T) {
	c := mustLoad(t, base.with("RELAY_STATIC_TOKENS", tokenA+","+tokenB))
	if c.StaticTokens[0].Reveal() != tokenA {
		t.Fatal("Reveal does not return the token")
	}

	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%T%v"} {
		out = append(out, fmt.Sprintf(verb, c), fmt.Sprintf(verb, *c),
			fmt.Sprintf(verb, c.StaticTokens), fmt.Sprintf(verb, c.StaticTokens[0]))
	}
	out = append(out, fmt.Sprint(c), fmt.Sprintln(c.StaticTokens[1]), c.StaticTokens[0].String(),
		c.StaticTokens[0].GoString())
	if got := c.StaticTokens[0].GoString(); got != "[redacted]" {
		t.Errorf("GoString = %q", got)
	}
	if got, err := c.StaticTokens[0].MarshalText(); err != nil || string(got) != "[redacted]" {
		t.Errorf("MarshalText = %q, %v", got, err)
	}

	js, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(js))

	for _, h := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var b bytes.Buffer
		log := slog.New(h(&b))
		log.Info("config", "config", c, "tokens", c.StaticTokens, "token", c.StaticTokens[0])
		out = append(out, b.String())
	}

	for _, s := range out {
		for _, tok := range []string{tokenA, tokenB} {
			if strings.Contains(s, tok) || strings.Contains(s, fmt.Sprintf("%x", tok)) ||
				strings.Contains(s, tok[:8]) {
				t.Fatalf("token leaks: %q", s)
			}
		}
	}
	if !strings.Contains(string(js), `"[redacted]"`) {
		t.Errorf("JSON does not show the redaction: %s", js)
	}
}

func TestLogLevelSlog(t *testing.T) {
	if _, ok := LogOff.Slog(); ok {
		t.Error("LogOff has a slog level")
	}
	for l, want := range map[LogLevel]slog.Level{LogError: slog.LevelError, LogInfo: slog.LevelInfo, LogDebug: slog.LevelDebug} {
		if got, ok := l.Slog(); !ok || got != want {
			t.Errorf("%s.Slog() = %v, %v", l, got, ok)
		}
	}
}

func TestUnknownVars(t *testing.T) {
	got := UnknownVars([]string{
		"PATH=/usr/bin",
		"RELAY_AUTH=static",
		"RELAY_AUTHH=static",
		"RELAY_DENY_CIDR=10.0.0.0/8",
		"RELAY_STATIC_TOKEN=" + tokenA,
		"RELAY_COMPLETELY_DIFFERENT_THING=1",
		"RELAY_AUTHH=again",
		"RELAY_=x",
		"NOT_RELAY_AUTH=1",
		// Kubernetes sets these for a service named relay.
		"RELAY_SERVICE_HOST=10.0.0.1", "RELAY_SERVICE_PORT=443", "RELAY_SERVICE_PORT_HTTPS=443",
		"RELAY_PORT=tcp://10.0.0.1:443", "RELAY_PORT_443_TCP=tcp://10.0.0.1:443",
		"RELAY_PORT_443_TCP_ADDR=10.0.0.1", "RELAY_NAME=/app/relay",
		"malformed",
	})
	want := []string{
		`"RELAY_" is not a setting of the relay and is ignored.`,
		`"RELAY_AUTHH" is not a setting of the relay and is ignored. Did you mean RELAY_AUTH?`,
		`"RELAY_COMPLETELY_DIFFERENT_THING" is not a setting of the relay and is ignored.`,
		`"RELAY_DENY_CIDR" is not a setting of the relay and is ignored. Did you mean RELAY_DENY_CIDRS?`,
		`"RELAY_STATIC_TOKEN" is not a setting of the relay and is ignored. Did you mean RELAY_STATIC_TOKENS?`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("UnknownVars:\n got %q\nwant %q", got, want)
	}
	if strings.Contains(strings.Join(got, ""), tokenA) {
		t.Error("UnknownVars shows a value")
	}
	if got := UnknownVars([]string{"RELAY_AUTH=static"}); len(got) != 0 {
		t.Errorf("known variables give %q", got)
	}
}

func TestLoadEnviron(t *testing.T) {
	c, warnings, err := LoadEnviron([]string{
		"HOME=/root",
		"RELAY_PUBLIC_NAME=relay.example.com",
		"RELAY_ACME=true",
		"RELAY_AUTH=static",
		"RELAY_STATIC_TOKENS=" + tokenB, // the value holds = signs
		"RELAY_ALLOW_CIDRS=127.0.0.0/8",
		"RELAY_LOGG=debug",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.StaticTokenValues(); !slices.Equal(got, []string{tokenB}) {
		t.Errorf("the token was not read whole")
	}
	if len(c.Warnings) != 2 || !strings.Contains(c.Warnings[0], "RELAY_ALLOW_CIDRS") ||
		!strings.Contains(c.Warnings[1], "Did you mean RELAY_LOG?") {
		t.Errorf("warnings = %q", c.Warnings)
	}
	if !slices.Equal(warnings, c.Warnings) {
		t.Errorf("returned warnings = %q, Config has %q", warnings, c.Warnings)
	}
}

// TestLoadEnvironKeepsHintsOnError: a misspelled required variable fails the load, and the
// hint that names the mistake must still reach the operator.
func TestLoadEnvironKeepsHintsOnError(t *testing.T) {
	c, warnings, err := LoadEnviron([]string{
		"RELAY_ACME=true",
		"RELAY_PUBLIC_NAMES=relay.example.com", // one letter too many
		"RELAY_AUTH=bearer",                    // makes the tokens look unused
		"RELAY_STATIC_TOKENS=" + tokenA,
		"RELAY_UNSAFE_PLAINTEXT=false",
	})
	if c != nil || err == nil {
		t.Fatalf("LoadEnviron = %v, %v, want an error", c, err)
	}
	var vars []string
	for _, p := range problems(t, err) {
		vars = append(vars, p.Var)
	}
	if want := []string{"RELAY_PUBLIC_NAME", "RELAY_AUTH"}; !slices.Equal(vars, want) {
		t.Errorf("problems = %v, want %v", vars, want)
	}
	// Only the hint. The warning "static tokens are not used" would be wrong here: RELAY_AUTH
	// was not understood.
	want := []string{`"RELAY_PUBLIC_NAMES" is not a setting of the relay and is ignored. Did you mean RELAY_PUBLIC_NAME?`}
	if !slices.Equal(warnings, want) {
		t.Errorf("warnings:\n got %q\nwant %q", warnings, want)
	}

	if _, warnings, err := LoadEnviron([]string{"RELAY_ACME=true"}); err == nil || len(warnings) != 0 {
		t.Errorf("without unknown variables: warnings %q, error %v", warnings, err)
	}
}

func TestKeyDirFromEnv(t *testing.T) {
	// Nothing but RELAY_KEY_DIR is read, so `otus-relay keys mirror` needs no other setting.
	var asked []string
	getenv := func(e env) func(string) string {
		return func(name string) string {
			asked = append(asked, name)
			return e[name]
		}
	}
	if got := KeyDirFromEnv(getenv(env{})); got != "/var/lib/otus-relay/keys" {
		t.Errorf("default = %q", got)
	}
	if got := KeyDirFromEnv(getenv(env{"RELAY_KEY_DIR": "  /data/keys\n", "RELAY_AUTH": "nonsense"})); got != "/data/keys" {
		t.Errorf("set = %q", got)
	}
	if got := KeyDirFromEnv(getenv(env{"RELAY_KEY_DIR": " "})); got != "/var/lib/otus-relay/keys" {
		t.Errorf("blank = %q", got)
	}
	if slices.ContainsFunc(asked, func(n string) bool { return n != "RELAY_KEY_DIR" }) {
		t.Errorf("KeyDirFromEnv read %v", asked)
	}
	// Load gives the same answer.
	if c := mustLoad(t, base.with("RELAY_KEY_DIR", "/data/keys")); c.KeyDir != "/data/keys" {
		t.Errorf("Load KeyDir = %q", c.KeyDir)
	}
}

func TestKeyRecoveryWarnings(t *testing.T) {
	c := mustLoad(t, base.with("RELAY_AUTH", "static", "RELAY_STATIC_TOKENS", tokenA,
		"RELAY_UNSAFE_KEY_RESET", "true", "RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE", "false"))
	if !c.UnsafeKeyReset || c.UnsafeAllowMissingSpentStore {
		t.Errorf("UnsafeKeyReset %v, UnsafeAllowMissingSpentStore %v", c.UnsafeKeyReset, c.UnsafeAllowMissingSpentStore)
	}
	if len(c.Warnings) != 1 || c.Warnings[0] != "RELAY_UNSAFE_KEY_RESET is on but has no effect: RELAY_AUTH does not include privacypass." {
		t.Errorf("warnings = %q", c.Warnings)
	}
	if _, err := Load(base.with("RELAY_UNSAFE_KEY_RESET", "yes").getenv); err == nil ||
		!strings.Contains(err.Error(), "RELAY_UNSAFE_KEY_RESET: ") {
		t.Errorf("bad boolean: %v", err)
	}
}

func TestMirrorFromEnv(t *testing.T) {
	// Only the three mirror variables are read, so the command needs no other setting.
	var asked []string
	getenv := func(e env) func(string) string {
		return func(name string) string {
			asked = append(asked, name)
			return e[name]
		}
	}
	m, err := MirrorFromEnv(getenv(env{"RELAY_AUTH": "nonsense", "RELAY_STATIC_TOKENS_FILE": "/nowhere"}))
	want := MirrorSettings{KeyDir: "/var/lib/otus-relay/keys", KeyRotation: 720 * time.Hour, BatchMax: 100}
	if err != nil || m != want {
		t.Errorf("defaults: %+v, %v", m, err)
	}
	m, err = MirrorFromEnv(getenv(env{"RELAY_KEY_DIR": "/data/keys", "RELAY_KEY_ROTATION": " 96h ", "RELAY_BATCH_MAX": "7"}))
	want = MirrorSettings{KeyDir: "/data/keys", KeyRotation: 96 * time.Hour, BatchMax: 7}
	if err != nil || m != want {
		t.Errorf("set: %+v, %v", m, err)
	}
	for _, n := range asked {
		if n != "RELAY_KEY_DIR" && n != "RELAY_KEY_ROTATION" && n != "RELAY_BATCH_MAX" {
			t.Errorf("MirrorFromEnv read %s", n)
		}
	}
	_, err = MirrorFromEnv(env{"RELAY_KEY_ROTATION": "30d", "RELAY_BATCH_MAX": "many"}.getenv)
	if err == nil || !strings.Contains(err.Error(), "RELAY_KEY_ROTATION: \"30d\" is not a duration") ||
		!strings.Contains(err.Error(), "RELAY_BATCH_MAX: \"many\" is not a whole number") {
		t.Errorf("bad values: %v", err)
	}
	if _, err := MirrorFromEnv(env{"RELAY_KEY_ROTATION": "24h"}.getenv); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("short rotation: %v", err)
	}
}

func TestHealthFromEnv(t *testing.T) {
	// Only the four variables the probe needs are read: a tokens file that only the service can
	// read, or any other bad setting, does not stop it.
	var asked []string
	getenv := func(e env) func(string) string {
		return func(name string) string {
			asked = append(asked, name)
			return e[name]
		}
	}
	h, err := HealthFromEnv(getenv(env{"RELAY_AUTH": "static", "RELAY_STATIC_TOKENS_FILE": "/nowhere"}))
	if want := (HealthSettings{ListenAddr: ":443"}); err != nil || !reflect.DeepEqual(h, want) {
		t.Errorf("defaults: %+v, %v", h, err)
	}
	h, err = HealthFromEnv(getenv(env{"RELAY_LISTEN_ADDR": "127.0.0.1:8080", "RELAY_PROXY_PROTOCOL_FROM": "127.0.0.0/8", "RELAY_PUBLIC_NAME": "Relay.Example.com.", "RELAY_UNSAFE_PLAINTEXT": "true"}))
	want := HealthSettings{ListenAddr: "127.0.0.1:8080", ProxyProtocolFrom: prefixes(t, "127.0.0.0/8"), PublicName: "relay.example.com", UnsafePlaintext: true}
	if err != nil || !reflect.DeepEqual(h, want) {
		t.Errorf("set: %+v, %v", h, err)
	}
	for _, n := range asked {
		if !slices.Contains([]string{"RELAY_LISTEN_ADDR", "RELAY_PROXY_PROTOCOL_FROM", "RELAY_PUBLIC_NAME", "RELAY_UNSAFE_PLAINTEXT"}, n) {
			t.Errorf("HealthFromEnv read %s", n)
		}
	}
	_, err = HealthFromEnv(env{"RELAY_LISTEN_ADDR": "nowhere", "RELAY_PROXY_PROTOCOL_FROM": "0.0.0.0/0", "RELAY_UNSAFE_PLAINTEXT": "maybe"}.getenv)
	for _, v := range []string{"RELAY_LISTEN_ADDR: ", "RELAY_PROXY_PROTOCOL_FROM: ", "RELAY_UNSAFE_PLAINTEXT: "} {
		if err == nil || !strings.Contains(err.Error(), v) {
			t.Errorf("bad values: %v, want a problem with %s", err, v)
		}
	}
}

func TestEditDistance(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"", "", 0}, {"a", "", 1}, {"", "abc", 3}, {"kitten", "sitting", 3},
		{"RELAY_AUTH", "RELAY_AUTHH", 1}, {"RELAY_LOG", "RELAY_LOG", 0},
	}
	for _, tt := range tests {
		if got := editDistance(tt.a, tt.b); got != tt.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

// FuzzLoad feeds one arbitrary value to one variable. Load must not panic, must name the
// variable when it rejects the value, and must never repeat a static token.
func FuzzLoad(f *testing.F) {
	seeds := []string{
		"", "true", "1", ":443", "[::1]:8443", "relay.example.com", "static,privacypass", "none",
		"720h", "22", "-1", "10.0.0.0/8,2001:db8::/32", "::ffff:10.0.0.0/104", "fe80::1%eth0",
		"https://example.com/keys.json", "ops@example.com", "debug", "json", tokenA, tokenA + "," + tokenB,
		"\x00", "é", ",", "9999999999999999999999", "1e3", " 5s ", "a=b",
	}
	// Two starting points: a self-hosted relay, and the local test setup, where the rules for
	// unsafe settings apply. The second gets the values that matter for those rules.
	bases := []env{base, local}
	unsafe := []string{
		"true", "none", "static", ":8080", "0.0.0.0:8080", "localhost:1", "127.0.0.1\r\n:1", ":+1", ".",
		"0.0.0.0/0", "::/0", "fc00::/6", "192.168.0.0/16", "500us", "http://user:hunter2@example.com/x",
	}
	for i := range Vars {
		for _, s := range seeds {
			f.Add(uint8(i), s) //nolint:gosec // Vars is short.
		}
		for _, s := range unsafe {
			f.Add(uint8(i), s)           //nolint:gosec // Vars is short.
			f.Add(uint8(len(Vars)+i), s) //nolint:gosec // Vars is short.
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, value string) {
		name := Vars[int(which)%len(Vars)]
		e := bases[int(which)/len(Vars)%len(bases)].with(name, value)
		c, err := Load(e.getenv)
		if (c == nil) == (err == nil) {
			t.Fatalf("Load returned config %v and error %v", c != nil, err)
		}
		var msgs string
		if err != nil {
			for _, p := range problems(t, err) {
				if !slices.Contains(Vars, p.Var) {
					t.Fatalf("problem names an unknown variable: %q", p.Var)
				}
			}
			msgs = err.Error()
		} else {
			msgs = strings.Join(c.Warnings, "\n")
			if !c.HasAuth(AuthStatic) && len(c.StaticTokens) != 0 {
				t.Fatal("tokens kept although static is off")
			}
			for _, tok := range c.StaticTokens {
				if len(tok) < MinStaticTokenLen || len(tok) > MaxStaticTokenLen {
					t.Fatalf("accepted a token of %d characters", len(tok))
				}
			}
			if c.KeyRotation < MinKeyRotation || c.BatchMax < 1 || c.PoWBits < 0 || c.PoWBits > 32 {
				t.Fatalf("accepted out of range values: %+v", c)
			}
			checkUnsafeRules(t, c)
		}
		if name == "RELAY_KEY_MIRROR" || name == "RELAY_ACME_DIRECTORY_URL" {
			if v := strings.TrimSpace(value); len(v) >= 8 && err != nil && strings.Contains(msgs, v) {
				t.Fatalf("message repeats a URL: %q", msgs)
			}
		}
		if name == tokensVar {
			for _, tok := range strings.Split(value, ",") {
				if tok = strings.TrimSpace(tok); len(tok) >= 8 && strings.Contains(msgs, tok) {
					t.Fatalf("message repeats a token: %q", msgs)
				}
			}
		}
	})
}

// checkUnsafeRules checks, on an accepted Config, the rules that keep test-only settings off
// public listeners.
func checkUnsafeRules(t *testing.T, c *Config) {
	t.Helper()
	host, port, err := splitHostPort(c.ListenAddr)
	if err != nil {
		t.Fatalf("accepted the listen address %q: %v", c.ListenAddr, err)
	}
	if strings.ContainsAny(c.ListenAddr, " \t\r\n") {
		t.Fatalf("accepted a listen address with white space: %q", c.ListenAddr)
	}
	loopback := strings.EqualFold(host, "localhost")
	if ip, err := netip.ParseAddr(host); err == nil {
		loopback = ip.Unmap().IsLoopback()
	}
	if (c.UnsafePlaintext || c.HasAuth(AuthNone)) && !loopback && !c.UnsafePublicListener {
		t.Fatalf("accepted an unsafe mode on the listener %q", c.ListenAddr)
	}
	if c.UnsafePlaintext && c.HasAuth(AuthStatic) {
		t.Fatal("accepted static tokens over plain HTTP")
	}
	if c.UnsafePlaintext && (c.ACME || c.TLSCertFile != "") {
		t.Fatal("accepted plain HTTP together with a TLS source")
	}
	for _, p := range c.AllowCIDRs {
		a := p.Addr()
		ok := p.IsValid() && (a.IsLoopback() || a.IsPrivate() ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(a))
		// The last address of the prefix must be of the same kind as the first.
		last := netip.PrefixFrom(a, p.Bits()).Masked().Addr()
		if b := last.AsSlice(); ok {
			for i := p.Bits(); i < len(b)*8; i++ {
				b[i/8] |= 1 << (7 - i%8)
			}
			end, _ := netip.AddrFromSlice(b)
			ok = end.IsLoopback() || end.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(end)
		}
		if !ok {
			t.Fatalf("accepted the allow entry %s", p)
		}
	}
	if c.MetricsAddr != "" {
		if _, m, err := splitHostPort(c.MetricsAddr); err != nil || m == 0 || m == port {
			t.Fatalf("accepted the metrics address %q next to %q", c.MetricsAddr, c.ListenAddr)
		}
	}
}

// TestDocsMatchVars keeps the docs and the deployment examples in step with Vars: the
// configuration page describes every variable, and no file names a variable the relay does
// not read.
func TestDocsMatchVars(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	reference := read("docs/configuration.md")
	for _, v := range Vars {
		if !strings.Contains(reference, "| `"+v+"` |") {
			t.Errorf("docs/configuration.md has no table row for %s", v)
		}
	}

	files := []string{"README.md", "docker-compose.yml", "deploy/env.example", "deploy/otus-relay.service"}
	docs, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		files = append(files, filepath.Join("docs", filepath.Base(d)))
	}
	// Names the docs use on purpose although the relay does not read them.
	examples := []string{"RELAY_AUTHH", "RELAY_SERVICE_HOST"}
	name := regexp.MustCompile(`\bRELAY_[A-Z0-9_]+`)
	for _, f := range files {
		for _, v := range name.FindAllString(read(f), -1) {
			if !slices.Contains(Vars, v) && !slices.Contains(examples, v) {
				t.Errorf("%s names %s, which is not a setting of the relay", f, v)
			}
		}
	}
}

// TestDocsExamplesLoad loads every example the docs and the deployment files give, with a
// token where they leave a blank for one. An example that the relay refuses is a wrong doc.
func TestDocsExamplesLoad(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// fill replaces the placeholders an operator has to fill in.
	fill := func(name, value string) string {
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch {
		case name == "RELAY_STATIC_TOKENS" && (value == "" || strings.ContainsAny(value, "<$")):
			return tokenA
		case name == "RELAY_SELF_ADDRS" && strings.Contains(value, "$"):
			return "203.0.113.7,2001:db8::7"
		}
		return value
	}
	load := func(t *testing.T, what string, e env, wantWarnings int) {
		t.Helper()
		if len(e) == 0 {
			t.Fatalf("%s: no settings found", what)
		}
		c, err := Load(e.getenv)
		if err != nil {
			t.Fatalf("%s does not load:\n%v", what, err)
		}
		if len(c.Warnings) != wantWarnings {
			t.Errorf("%s: %d warnings, want %d: %q", what, len(c.Warnings), wantWarnings, c.Warnings)
		}
	}

	// docs/configuration.md: the sh blocks under "Examples". The last is the local test
	// setup, which warns about plain HTTP and about no authentication.
	_, examples, ok := strings.Cut(read("docs/configuration.md"), "\n## Examples\n")
	if !ok {
		t.Fatal("docs/configuration.md has no Examples section")
	}
	blocks := strings.Split(examples, "```sh\n")[1:]
	if len(blocks) != 3 {
		t.Fatalf("found %d examples, want 3", len(blocks))
	}
	for i, block := range blocks {
		block, _, _ = strings.Cut(block, "```")
		e := env{}
		for line := range strings.Lines(block) {
			if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				e[name] = fill(name, value)
			}
		}
		load(t, fmt.Sprintf("docs/configuration.md example %d", i+1), e, []int{0, 0, 2}[i])
	}

	// deploy/env.example, as shipped and with a token.
	e := env{}
	for line := range strings.Lines(read("deploy/env.example")) {
		line = strings.TrimSpace(line)
		if name, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			e[name] = fill(name, value)
		}
	}
	load(t, "deploy/env.example", e, 0)

	// docker-compose.yml: the environment of the service.
	e = env{}
	setting := regexp.MustCompile(`^\s+(RELAY_[A-Z0-9_]+):\s*(.*)$`)
	for line := range strings.Lines(read("docker-compose.yml")) {
		if m := setting.FindStringSubmatch(strings.TrimRight(line, "\r\n")); m != nil {
			e[m[1]] = fill(m[1], m[2])
		}
	}
	load(t, "docker-compose.yml", e, 0)
	if len(mustLoad(t, e).SelfAddrs) == 0 {
		t.Error("docker-compose.yml does not set RELAY_SELF_ADDRS")
	}
	if !strings.Contains(read("docker-compose.yml"), "${RELAY_SELF_ADDRS:?") {
		t.Error("docker-compose.yml does not require RELAY_SELF_ADDRS")
	}
}

// The limits of config are the issuer's, so a valid configuration never fails privacypass.New.
func TestIssuerLimits(t *testing.T) {
	if MinKeyRotation <= privacypass.PublishAhead || MinKeyRotation%time.Second != 0 {
		t.Errorf("MinKeyRotation %v does not satisfy the issuer (> %v, whole seconds)", MinKeyRotation, privacypass.PublishAhead)
	}
	if defaultKeyRotation < MinKeyRotation || defaultKeyRotation%time.Second != 0 {
		t.Errorf("defaultKeyRotation %v", defaultKeyRotation)
	}
	if maxBatchMax != privacypass.MaxBatchLimit || maxIssuancePerDay != privacypass.MaxIssuancePerDay || maxPoWBits > privacypass.MaxPoWBits {
		t.Error("config limits differ from the issuer's")
	}
}
