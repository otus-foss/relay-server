package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/config"
	"github.com/otus-foss/relay-server/internal/metrics"
	"github.com/otus-foss/relay-server/internal/privacypass"
	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
	"github.com/otus-foss/relay-server/internal/proxy"
)

const token = "unit-static-token-0123456789abcdefghijkl"

func loadEnv(t *testing.T, env map[string]string) *config.Config {
	t.Helper()
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// plainEnv is a local test relay: plain HTTP on loopback without authentication. Static tokens
// over plain HTTP are refused by config.
func plainEnv() map[string]string {
	return map[string]string{
		"RELAY_LISTEN_ADDR":           "127.0.0.1:0",
		"RELAY_UNSAFE_PLAINTEXT":      "true",
		"RELAY_AUTH":                  "none",
		"RELAY_ALLOW_UNAUTHENTICATED": "true",
	}
}

func run(env map[string]string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	var environ []string
	for k, v := range env {
		environ = append(environ, k+"="+v)
	}
	code := Main(context.Background(), Env{Args: args, Environ: environ, Stdout: &stdout, Stderr: &stderr, Version: "v1.2.3"})
	return code, stdout.String(), stderr.String()
}

func TestMainCommands(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		code    int
		stdout  string
		stderr  string
		comment string
	}{
		{args: []string{"version"}, code: ExitOK, stdout: "v1.2.3\n"},
		{args: []string{"--version"}, code: ExitOK, stdout: "v1.2.3\n"},
		{args: []string{"help"}, code: ExitOK, stdout: "Usage: otus-relay"},
		{args: []string{"-h"}, code: ExitOK, stdout: "keys mirror"},
		{args: []string{"nope"}, code: ExitUsage, stderr: `unknown command "nope"`},
		{args: []string{"serve", "x"}, code: ExitUsage, stderr: "serve takes no arguments"},
		{args: []string{"healthcheck", "x"}, code: ExitUsage, stderr: "healthcheck takes no arguments"},
		{args: []string{"keys"}, code: ExitUsage, stderr: `needs "mirror"`},
		{args: []string{"keys", "list"}, code: ExitUsage, stderr: `needs "mirror"`},
	} {
		code, stdout, stderr := run(nil, tc.args...)
		if code != tc.code || !strings.Contains(stdout, tc.stdout) || !strings.Contains(stderr, tc.stderr) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, stdout, stderr)
		}
	}
}

func TestBadConfigIsReported(t *testing.T) {
	env := map[string]string{
		"RELAY_AUTH":          "static",
		"RELAY_STATIC_TOKENS": "short-secret-x",
		"RELAY_LOG":           "off",
		"RELAY_AUTHH":         "static",
	}
	for _, cmd := range [][]string{nil, {"serve"}} {
		code, _, stderr := run(env, cmd...)
		if code != ExitError {
			t.Errorf("%v: exit %d, want %d", cmd, code, ExitError)
		}
		if !strings.Contains(stderr, "RELAY_STATIC_TOKENS:") || !strings.Contains(stderr, "RELAY_ACME:") {
			t.Errorf("%v: stderr lacks the problems: %q", cmd, stderr)
		}
		// The hint about the unknown name comes first, once.
		if !strings.HasPrefix(stderr, `otus-relay: warning: "RELAY_AUTHH" is not a setting`) ||
			strings.Count(stderr, "RELAY_AUTHH") != 1 {
			t.Errorf("%v: stderr lacks the unknown variable hint: %q", cmd, stderr)
		}
		if strings.Contains(stderr, "short-secret") {
			t.Errorf("%v: stderr repeats the token", cmd)
		}
	}

	// healthcheck reads only its three settings: the bad ones above, and a tokens file it cannot
	// read, do not matter. Nothing listens on port 1, so the probe itself fails.
	env["RELAY_STATIC_TOKENS_FILE"] = filepath.Join(t.TempDir(), "unreadable")
	env["RELAY_LISTEN_ADDR"] = "127.0.0.1:1"
	code, _, stderr := run(env, "healthcheck")
	if code != ExitError || !strings.HasPrefix(stderr, "otus-relay: healthcheck: ") || strings.Contains(stderr, "RELAY_STATIC_TOKENS") {
		t.Errorf("healthcheck: exit %d, stderr %q", code, stderr)
	}
	env["RELAY_UNSAFE_PLAINTEXT"] = "maybe"
	if code, _, stderr := run(env, "healthcheck"); code != ExitError || !strings.Contains(stderr, "RELAY_UNSAFE_PLAINTEXT: ") {
		t.Errorf("healthcheck with a bad setting: exit %d, stderr %q", code, stderr)
	}
}

func TestKeysMirror(t *testing.T) {
	// Only RELAY_KEY_DIR, RELAY_KEY_ROTATION and RELAY_BATCH_MAX matter: the rest of this
	// configuration is invalid, and a tokens file that cannot be read is no obstacle.
	env := map[string]string{
		"RELAY_AUTH":               "static",
		"RELAY_STATIC_TOKENS_FILE": filepath.Join(t.TempDir(), "unreadable"),
		"RELAY_KEY_DIR":            t.TempDir(),
	}
	if code, _, stderr := run(env, "keys", "mirror"); code != ExitError || !strings.Contains(stderr, "start the relay first") {
		t.Errorf("empty key dir: exit %d, %q", code, stderr)
	}
	env["RELAY_KEY_ROTATION"] = "30d"
	env["RELAY_BATCH_MAX"] = "0"
	code, _, stderr := run(env, "keys", "mirror")
	if code != ExitError || !strings.Contains(stderr, `RELAY_KEY_ROTATION: "30d" is not a duration`) ||
		!strings.Contains(stderr, "RELAY_BATCH_MAX: 0 is out of range") {
		t.Errorf("bad settings: exit %d, %q", code, stderr)
	}

	// After a start, the mirror lists the issuer's keys with its batch max.
	dir := t.TempDir()
	env = plainEnv()
	env["RELAY_AUTH"] = "privacypass"
	env["RELAY_ALLOW_UNAUTHENTICATED"] = ""
	env["RELAY_PUBLIC_NAME"] = "relay.example.com"
	env["RELAY_KEY_DIR"] = dir
	env["RELAY_KEY_ROTATION"] = "96h"
	env["RELAY_BATCH_MAX"] = "7"
	ctx, cancel := context.WithCancel(context.Background())
	if err := Run(ctx, loadEnv(t, env), &bytes.Buffer{}, Options{
		Ready:       func(Addrs) { cancel() },
		Metrics:     metrics.NewRegistry(),
		GenerateKey: (&pptest.Generator{}).Generate,
	}); err != nil {
		t.Fatal(err)
	}
	// The relay wrote the mirror file with its own settings; the command prints it, whatever
	// rotation its own shell has.
	file, err := os.ReadFile(filepath.Join(dir, privacypass.MirrorFileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, menv := range []map[string]string{
		{"RELAY_KEY_DIR": dir},
		{"RELAY_KEY_DIR": dir, "RELAY_KEY_ROTATION": "100h"},
	} {
		code, stdout, stderr := run(menv, "keys", "mirror")
		if code != ExitOK || stdout != string(file) || !strings.Contains(stderr, "printing "+filepath.Join(dir, "mirror.json")) {
			t.Errorf("%v: exit %d, %q, %q", menv, code, stdout, stderr)
		}
	}
	var doc privacypass.Directory
	if json.Unmarshal(file, &doc) != nil || len(doc.TokenKeys) == 0 || doc.BatchMax != 7 {
		t.Errorf("mirror file: %s", file)
	}

	// Without the file (a key dir from an older relay), the document is computed with the
	// rotation of this shell, and stderr says which.
	if err := os.Remove(filepath.Join(dir, privacypass.MirrorFileName)); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run(map[string]string{"RELAY_KEY_DIR": dir, "RELAY_KEY_ROTATION": "96h", "RELAY_BATCH_MAX": "7"}, "keys", "mirror")
	if code != ExitOK || stdout != string(file) || !strings.Contains(stderr, "is missing") || !strings.Contains(stderr, "RELAY_KEY_ROTATION=96h0m0s (as set here)") {
		t.Errorf("computed mirror: exit %d, %q, %q", code, stdout, stderr)
	}
	code, _, stderr = run(map[string]string{"RELAY_KEY_DIR": dir, "RELAY_BATCH_MAX": "7"}, "keys", "mirror")
	if code != ExitOK || !strings.Contains(stderr, "RELAY_KEY_ROTATION=720h0m0s (the default") {
		t.Errorf("computed mirror with the default rotation: exit %d, %q", code, stderr)
	}

	// A file that is not a mirror document is an error, not printed.
	if err := os.WriteFile(filepath.Join(dir, privacypass.MirrorFileName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := run(map[string]string{"RELAY_KEY_DIR": dir}, "keys", "mirror"); code != ExitError || stdout != "" || !strings.Contains(stderr, "is not a key mirror document") {
		t.Errorf("bad mirror file: exit %d, %q, %q", code, stdout, stderr)
	}
}

func TestWarningsPrinted(t *testing.T) {
	env := plainEnv()
	env["RELAY_LOG"] = "off"
	env["RELAY_LISTEN_ADDR"] = "127.0.0.1:1"
	// healthcheck is quiet about the warnings of a valid configuration.
	if _, _, stderr := run(env, "healthcheck"); strings.Contains(stderr, "warning") {
		t.Errorf("healthcheck printed warnings: %q", stderr)
	}
	// serve prints them once, with logging off. The port is taken, so serve stops at once.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	env["RELAY_LISTEN_ADDR"] = busy.Addr().String()
	code, _, stderr := run(env, "serve")
	if code != ExitError || strings.Count(stderr, "otus-relay: warning: RELAY_UNSAFE_PLAINTEXT") != 1 ||
		strings.Count(stderr, "otus-relay: warning: RELAY_AUTH=none") != 1 {
		t.Errorf("serve: exit %d, stderr %q", code, stderr)
	}
	// Run itself prints none: Main already did.
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	env["RELAY_LISTEN_ADDR"] = "127.0.0.1:0"
	if err := Run(ctx, loadEnv(t, env), &buf, Options{Ready: func(Addrs) { cancel() }, Metrics: metrics.NewRegistry()}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("Run wrote %q with logging off", buf.String())
	}
}

func TestStartupFailures(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()

	dir := t.TempDir()
	notPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"listen":       {map[string]string{"RELAY_LISTEN_ADDR": busy.Addr().String()}, "RELAY_LISTEN_ADDR"},
		"metrics":      {map[string]string{"RELAY_METRICS_ADDR": busy.Addr().String()}, "RELAY_METRICS_ADDR"},
		"cert":         {map[string]string{"RELAY_UNSAFE_PLAINTEXT": "", "RELAY_TLS_CERT_FILE": notPEM, "RELAY_TLS_KEY_FILE": notPEM}, "RELAY_TLS_CERT_FILE"},
		"acme cache":   {map[string]string{"RELAY_UNSAFE_PLAINTEXT": "", "RELAY_ACME": "true", "RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_ACME_CACHE_DIR": filepath.Join(blocked, "acme")}, "RELAY_ACME_CACHE_DIR"},
		"issuer keys":  {map[string]string{"RELAY_AUTH": "privacypass", "RELAY_ALLOW_UNAUTHENTICATED": "", "RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_KEY_DIR": filepath.Join(blocked, "keys")}, "key dir"},
		"logs on fail": {map[string]string{"RELAY_LISTEN_ADDR": busy.Addr().String(), "RELAY_LOG": "error", "RELAY_LOG_FORMAT": "json"}, `"msg":"relay: startup failed"`},
	} {
		t.Run(name, func(t *testing.T) {
			env := plainEnv()
			for k, v := range tc.env {
				if v == "" {
					delete(env, k)
				} else {
					env[k] = v
				}
			}
			cfg := loadEnv(t, env)
			var stderr bytes.Buffer
			err := Run(context.Background(), cfg, &stderr, Options{
				Ready:       func(Addrs) { t.Error("relay started") },
				Metrics:     metrics.NewRegistry(),
				GenerateKey: (&pptest.Generator{}).Generate,
			})
			if err == nil {
				t.Fatal("Run succeeded")
			}
			if !strings.Contains(err.Error()+stderr.String(), tc.want) {
				t.Errorf("error %q, stderr %q: want %q", err, stderr.String(), tc.want)
			}
		})
	}
}

// TestNoKeysWithoutListener checks the startup order: a port that is taken stops the relay before
// the issuer makes its first key.
func TestNoKeysWithoutListener(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	for _, v := range []string{"RELAY_LISTEN_ADDR", "RELAY_METRICS_ADDR"} {
		t.Run(v, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "keys")
			env := plainEnv()
			delete(env, "RELAY_ALLOW_UNAUTHENTICATED")
			env["RELAY_AUTH"] = "privacypass"
			env["RELAY_PUBLIC_NAME"] = "relay.example.com"
			env["RELAY_KEY_DIR"] = dir
			env[v] = busy.Addr().String()
			err := Run(context.Background(), loadEnv(t, env), &bytes.Buffer{}, Options{
				Ready:       func(Addrs) { t.Error("relay started") },
				Metrics:     metrics.NewRegistry(),
				GenerateKey: (&pptest.Generator{}).Generate,
			})
			if err == nil || !strings.Contains(err.Error(), v) {
				t.Fatalf("Run = %v, want a %s error", err, v)
			}
			if entries, err := os.ReadDir(dir); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("key dir after a failed bind: %v, %v", entries, err)
			}
		})
	}
}

func TestMetricsListenerClosedOnFailure(t *testing.T) {
	ml, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	env := plainEnv()
	env["RELAY_LISTEN_ADDR"] = busy.Addr().String()
	err = Run(context.Background(), loadEnv(t, env), &bytes.Buffer{}, Options{MetricsListener: ml})
	if err == nil {
		t.Fatal("Run succeeded")
	}
	if _, err := ml.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("metrics listener still open: %v", err)
	}
}

func TestAuthenticator(t *testing.T) {
	cfg := &config.Config{Auth: []config.AuthMode{config.AuthNone}}
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("none without RELAY_ALLOW_UNAUTHENTICATED was accepted")
	}
	cfg.AllowUnauthenticated = true
	if a, err := authenticator(cfg, nil); err != nil || a != (auth.None{}) {
		t.Errorf("none: %v, %v", a, err)
	}
	cfg.Auth = []config.AuthMode{config.AuthStatic, config.AuthNone}
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("none with another mode was accepted")
	}
	cfg.Auth = []config.AuthMode{config.AuthPrivacyPass}
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("privacypass without an issuer was accepted")
	}
	cfg.Auth = []config.AuthMode{config.AuthStatic}
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("static without secrets was accepted")
	}
	cfg.Auth = nil
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("no modes was accepted")
	}
	cfg.Auth = []config.AuthMode{"bogus"}
	if _, err := authenticator(cfg, nil); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// TestAuthByScheme checks that each credential reaches only the mode of its scheme: a Bearer
// secret, or no credential at all, leaves the Privacy Pass counters alone.
func TestAuthByScheme(t *testing.T) {
	reg := metrics.NewRegistry()
	issuer, err := privacypass.New(privacypass.Config{
		PublicName:  "relay.example.com",
		KeyDir:      t.TempDir(),
		Metrics:     reg,
		GenerateKey: (&pptest.Generator{}).Generate,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = issuer.Close() }()
	cfg := &config.Config{
		Auth:         []config.AuthMode{config.AuthPrivacyPass, config.AuthStatic},
		StaticTokens: []config.Secret{token},
	}
	a, err := authenticator(cfg, issuer)
	if err != nil {
		t.Fatal(err)
	}
	ch := a.Challenges()
	if len(ch) < 2 || !strings.HasPrefix(ch[0], "PrivateToken challenge=") || ch[len(ch)-1] != "Bearer" {
		t.Errorf("challenges = %q, want PrivateToken then Bearer", ch)
	}
	refused := func() string {
		var b bytes.Buffer
		if _, err := reg.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, line := range strings.Split(b.String(), "\n") {
			if strings.HasPrefix(line, "relay_privacypass_refused_total{") && !strings.HasSuffix(line, " 0") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "; ")
	}
	ctx := context.Background()
	for value, want := range map[string]error{
		"Bearer " + token:         nil,
		"bearer " + token:         nil,
		"BEARER  " + token:        nil,
		"Bearer " + token + "x":   auth.ErrUnauthorized,
		"Bearer":                  auth.ErrUnauthorized,
		"":                        auth.ErrUnauthorized,
		"Basic Zm9vOmJhcg==":      auth.ErrUnauthorized,
		token:                     auth.ErrUnauthorized,
		"PrivateTokenX token=abc": auth.ErrUnauthorized,
	} {
		if err := a.Authenticate(ctx, value); !errors.Is(err, want) {
			t.Errorf("%.20q: %v, want %v", value, err, want)
		}
	}
	if got := refused(); got != "" {
		t.Errorf("credentials for no or other schemes moved the Privacy Pass counters: %s", got)
	}
	// A PrivateToken credential reaches the issuer, and only the issuer.
	for _, value := range []string{"PrivateToken token=" + token, "privatetoken token=AAAA"} {
		if err := a.Authenticate(ctx, value); !errors.Is(err, auth.ErrUnauthorized) {
			t.Errorf("%.20q: %v", value, err)
		}
	}
	if got := refused(); !strings.Contains(got, `reason="redeem_malformed"} 2`) {
		t.Errorf("malformed tokens: counters %q", got)
	}

	// One mode alone routes the same way.
	cfg.Auth = []config.AuthMode{config.AuthStatic}
	if a, err = authenticator(cfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Authenticate(ctx, "Bearer "+token); err != nil {
		t.Errorf("static alone: %v", err)
	}
	if ch := a.Challenges(); len(ch) != 1 || ch[0] != "Bearer" {
		t.Errorf("static alone: challenges %q", ch)
	}
}

func TestServerTLS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	cfg := &config.Config{ACME: true, PublicName: "relay.example.com", ACMECacheDir: dir,
		ACMEDirectoryURL: "https://acme.invalid/directory"}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	tc, err := serverTLS(t.Context(), cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tc.NextProtos, []string{"http/1.1", proxy.ACMEProtocol}) || !tc.SessionTicketsDisabled {
		t.Errorf("ACME TLS config: protos %v, tickets off %v", tc.NextProtos, tc.SessionTicketsDisabled)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("ACME cache dir: %v, %v", fi, err)
	}
	if logs.Len() != 0 {
		t.Errorf("warnings for a closed cache dir: %s", logs.String())
	}
	// An existing cache dir open to others keeps its mode, with a warning.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := serverTLS(t.Context(), cfg, logger); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "RELAY_ACME_CACHE_DIR is accessible to group or others") {
		t.Errorf("no warning for an open cache dir: %q", logs.String())
	}
	if _, err := serverTLS(t.Context(), &config.Config{}, logger); err == nil {
		t.Error("no TLS source was accepted")
	}
	if tc, err := serverTLS(t.Context(), &config.Config{UnsafePlaintext: true}, logger); tc != nil || err != nil {
		t.Errorf("plaintext: %v, %v", tc, err)
	}
}

func TestHealthURL(t *testing.T) {
	for addr, want := range map[string]string{
		":443":            "https://127.0.0.1:443/healthz",
		"0.0.0.0:8443":    "https://127.0.0.1:8443/healthz",
		"[::]:443":        "https://[::1]:443/healthz",
		"192.0.2.7:443":   "https://192.0.2.7:443/healthz",
		"[2001:db8::1]:1": "https://[2001:db8::1]:1/healthz",
		"localhost:443":   "https://localhost:443/healthz",
	} {
		got, err := healthURL(config.HealthSettings{ListenAddr: addr})
		if err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", addr, got, err, want)
		}
	}
	if got, _ := healthURL(config.HealthSettings{ListenAddr: ":8080", UnsafePlaintext: true}); got != "http://127.0.0.1:8080/healthz" {
		t.Errorf("plaintext: %q", got)
	}
	if _, err := healthURL(config.HealthSettings{ListenAddr: ":0"}); err == nil {
		t.Error("port 0 was accepted")
	}
	if _, err := healthURL(config.HealthSettings{ListenAddr: "nonsense"}); err == nil {
		t.Error("a bad address was accepted")
	}
}

func TestHealthHandler(t *testing.T) {
	r := &relay{}
	h := r.handler()
	serve := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, path, nil))
		return w
	}
	if w := serve(http.MethodGet, HealthPath); w.Code != http.StatusServiceUnavailable {
		t.Errorf("not accepting: %d, want 503", w.Code)
	}
	r.accepting.Store(true)
	if w := serve(http.MethodGet, HealthPath); w.Code != http.StatusOK || w.Body.String() != "ok\n" {
		t.Errorf("accepting: %d %q", w.Code, w.Body.String())
	}
	if w := serve(http.MethodHead, HealthPath); w.Code != http.StatusOK {
		t.Errorf("HEAD: %d", w.Code)
	}
	if w := serve(http.MethodPost, HealthPath); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") == "" {
		t.Errorf("POST: %d", w.Code)
	}
	if w := serve(http.MethodGet, "/.well-known/private-token-issuer-directory"); w.Code != http.StatusNotFound {
		t.Errorf("issuer path without privacypass: %d, want 404", w.Code)
	}
}

func TestScaled(t *testing.T) {
	if scaled(16) != 64 {
		t.Error("scaled(16)")
	}
	big := int(^uint(0) >> 1)
	if scaled(big) != big {
		t.Error("scaled overflows")
	}
}
