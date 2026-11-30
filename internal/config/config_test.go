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
		"RELAY_LISTEN_ADDR":            " [::1]:8443 ",
		"RELAY_PUBLIC_NAME":            "relay.example.com",
		"RELAY_TLS_CERT_FILE":          "/etc/otus-relay/tls.crt",
		"RELAY_TLS_KEY_FILE":           "/etc/otus-relay/tls.key",
		"RELAY_ACME":                   "false",
		"RELAY_ACME_EMAIL":             "ops@example.com",
		"RELAY_ACME_CACHE_DIR":         "/data/acme",
		"RELAY_ACME_DIRECTORY_URL":     "https://acme-staging-v02.api.letsencrypt.org/directory",
		"RELAY_UNSAFE_PLAINTEXT":       "0",
		"RELAY_AUTH":                   "Static, privacypass",
		"RELAY_STATIC_TOKENS":          tokenA + " , " + tokenA,
		"RELAY_STATIC_TOKENS_FILE":     tokens,
		"RELAY_ALLOW_UNAUTHENTICATED":  "FALSE",
		"RELAY_KEY_DIR":                "/data/keys",
		"RELAY_KEY_ROTATION":           "72h",
		"RELAY_KEY_MIRROR":             "https://raw.githubusercontent.com/example/keys/main/relay.json",
		"RELAY_SPENT_MAX":              "1000",
		"RELAY_POW_BITS":               "0",
		"RELAY_ISSUANCE_PER_DAY":       "0",
		"RELAY_BATCH_MAX":              "1000",
		"RELAY_MAX_TUNNEL_BYTES":       "1048576",
		"RELAY_TUNNEL_LIFETIME":        "2m",
		"RELAY_IDLE_TIMEOUT":           "30s",
		"RELAY_HEADER_TIMEOUT":         "5s",
		"RELAY_DIAL_TIMEOUT":           "1500ms",
		"RELAY_MAX_TUNNELS_PER_CLIENT": "4",
		"RELAY_MAX_DIALS":              "32",
		"RELAY_MAX_TUNNELS":            "128",
		"RELAY_SELF_ADDRS":             "203.0.113.7, 2001:db8::1, ::ffff:198.51.100.9",
		"RELAY_DENY_CIDRS":             "198.51.100.77/24,2001:db8:1::/48,198.51.100.0/24,::ffff:10.0.0.0/104",
		"RELAY_ALLOW_CIDRS":            "127.0.0.1/32",
		"RELAY_METRICS_ADDR":           "127.0.0.1:9090",
		"RELAY_METRICS_ALLOW_PUBLIC":   "false",
		"RELAY_LOG":                    "DEBUG",
		"RELAY_LOG_FORMAT":             "json",
		"RELAY_SHUTDOWN_TIMEOUT":       "5s",
	})
	want := &Config{
		ListenAddr:          "[::1]:8443",
		PublicName:          "relay.example.com",
		TLSCertFile:         "/etc/otus-relay/tls.crt",
		TLSKeyFile:          "/etc/otus-relay/tls.key",
		ACMEEmail:           "ops@example.com",
		ACMECacheDir:        "/data/acme",
		ACMEDirectoryURL:    "https://acme-staging-v02.api.letsencrypt.org/directory",
		Auth:                []AuthMode{AuthStatic, AuthPrivacyPass},
		StaticTokens:        []Secret{tokenA, tokenB},
		KeyDir:              "/data/keys",
		KeyRotation:         72 * time.Hour,
		KeyMirror:           "https://raw.githubusercontent.com/example/keys/main/relay.json",
		SpentMax:            1000,
		PoWBits:             0,
		IssuancePerDay:      0,
		BatchMax:            1000,
		MaxTunnelBytes:      1 << 20,
		TunnelLifetime:      2 * time.Minute,
		IdleTimeout:         30 * time.Second,
		HeaderTimeout:       5 * time.Second,
		DialTimeout:         1500 * time.Millisecond,
		MaxTunnelsPerClient: 4,
		MaxDials:            32,
		MaxTunnels:          128,
		SelfAddrs:           prefixes(t, "203.0.113.7/32", "2001:db8::1/128", "198.51.100.9/32"),
		DenyCIDRs:           prefixes(t, "198.51.100.0/24", "2001:db8:1::/48", "10.0.0.0/8"),
		AllowCIDRs:          prefixes(t, "127.0.0.1/32"),
		MetricsAddr:         "127.0.0.1:9090",
		LogLevel:            LogDebug,
		LogFormat:           LogJSON,
		ShutdownTimeout:     5 * time.Second,
	}
	warnings := got.Warnings
	got.Warnings = nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("config:\n got %#v\nwant %#v", got, want)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "RELAY_ALLOW_CIDRS") {
		t.Errorf("warnings = %q, want one about RELAY_ALLOW_CIDRS", warnings)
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
		{"plaintext needs no name for static", env{"RELAY_UNSAFE_PLAINTEXT": "true", "RELAY_AUTH": "static", "RELAY_STATIC_TOKENS": tokenA, "RELAY_LISTEN_ADDR": "127.0.0.1:0"},
			func(t *testing.T, c *Config) {
				if !c.UnsafePlaintext || c.PublicName != "" || len(c.Warnings) != 1 {
					t.Errorf("plaintext = %v, name %q, warnings %q", c.UnsafePlaintext, c.PublicName, c.Warnings)
				}
			}},
		{"none with the explicit flag", env{"RELAY_UNSAFE_PLAINTEXT": "1", "RELAY_AUTH": "none", "RELAY_ALLOW_UNAUTHENTICATED": "True"},
			func(t *testing.T, c *Config) {
				if !c.HasAuth(AuthNone) || !c.AllowUnauthenticated || len(c.Warnings) != 2 {
					t.Errorf("auth = %v, warnings %q", c.Auth, c.Warnings)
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
		{"listen addr is a URL", base.with("RELAY_LISTEN_ADDR", "https://relay.example.com:443"), "RELAY_LISTEN_ADDR", "host"},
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
		{"ACME email is not an address", base.with("RELAY_ACME_EMAIL", "ops"), "RELAY_ACME_EMAIL", "email"},
		{"ACME email with a display name", base.with("RELAY_ACME_EMAIL", "Ops <ops@example.com>"), "RELAY_ACME_EMAIL", "email"},
		{"ACME directory over http", base.with("RELAY_ACME_DIRECTORY_URL", "http://acme.example.com/dir"), "RELAY_ACME_DIRECTORY_URL", "https://"},
		{"ACME directory without a host", base.with("RELAY_ACME_DIRECTORY_URL", "https:///dir"), "RELAY_ACME_DIRECTORY_URL", "no host"},
		{"ACME directory that does not parse", base.with("RELAY_ACME_DIRECTORY_URL", "https://exa mple.com/%zz"), "RELAY_ACME_DIRECTORY_URL", "not a URL"},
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
		{"allow unauthenticated bool with none", base.with("RELAY_AUTH", "none", "RELAY_ALLOW_UNAUTHENTICATED", "yes"), "RELAY_ALLOW_UNAUTHENTICATED", "boolean"},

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
		{"issuance negative", base.with("RELAY_ISSUANCE_PER_DAY", "-1"), "RELAY_ISSUANCE_PER_DAY", "too small"},
		{"batch max zero", base.with("RELAY_BATCH_MAX", "0"), "RELAY_BATCH_MAX", "1 to 1000"},
		{"batch max too big", base.with("RELAY_BATCH_MAX", "1001"), "RELAY_BATCH_MAX", "1 to 1000"},

		// Tunnel limits.
		{"tunnel bytes zero", base.with("RELAY_MAX_TUNNEL_BYTES", "0"), "RELAY_MAX_TUNNEL_BYTES", "too small"},
		{"tunnel bytes with a unit", base.with("RELAY_MAX_TUNNEL_BYTES", "16MiB"), "RELAY_MAX_TUNNEL_BYTES", "whole number"},
		{"tunnel lifetime zero", base.with("RELAY_TUNNEL_LIFETIME", "0s"), "RELAY_TUNNEL_LIFETIME", "greater than zero"},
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
		{"deny CIDR with too many bits", base.with("RELAY_DENY_CIDRS", "10.0.0.0/33"), "RELAY_DENY_CIDRS", "entry 1"},
		{"deny CIDR list with a stray comma", base.with("RELAY_DENY_CIDRS", "10.0.0.0/8,,192.0.2.0/24"), "RELAY_DENY_CIDRS", "entry 2 is empty"},
		{"deny CIDR separated by spaces", base.with("RELAY_DENY_CIDRS", "10.0.0.0/8 192.0.2.0/24"), "RELAY_DENY_CIDRS", "entry 1"},
		{"allow CIDR junk", base.with("RELAY_ALLOW_CIDRS", "all"), "RELAY_ALLOW_CIDRS", "entry 1"},

		// Metrics and logging.
		{"metrics on every interface", base.with("RELAY_METRICS_ADDR", ":9090"), "RELAY_METRICS_ADDR", "RELAY_METRICS_ALLOW_PUBLIC"},
		{"metrics on a public address", base.with("RELAY_METRICS_ADDR", "203.0.113.7:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics on a host name", base.with("RELAY_METRICS_ADDR", "metrics.internal:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics on the unspecified address", base.with("RELAY_METRICS_ADDR", "0.0.0.0:9090"), "RELAY_METRICS_ADDR", "loopback"},
		{"metrics without a port", base.with("RELAY_METRICS_ADDR", "127.0.0.1"), "RELAY_METRICS_ADDR", "host:port"},
		{"metrics on port zero", base.with("RELAY_METRICS_ADDR", "127.0.0.1:0"), "RELAY_METRICS_ADDR", "1 to 65535"},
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
	out = append(out, fmt.Sprint(c), fmt.Sprintln(c.StaticTokens[1]), c.StaticTokens[0].String())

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
	c, err := LoadEnviron([]string{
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

	if _, err := LoadEnviron([]string{"RELAY_LOGG=debug"}); err == nil {
		t.Error("LoadEnviron accepted an environment without a TLS source")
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
	for i := range Vars {
		for _, s := range seeds {
			f.Add(uint8(i), s) //nolint:gosec // Vars is short.
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, value string) {
		name := Vars[int(which)%len(Vars)]
		e := base.with(name, value)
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
