package app

import (
	"bytes"
	"context"
	"errors"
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

func plainEnv() map[string]string {
	return map[string]string{
		"RELAY_LISTEN_ADDR":      "127.0.0.1:0",
		"RELAY_UNSAFE_PLAINTEXT": "true",
		"RELAY_AUTH":             "static",
		"RELAY_STATIC_TOKENS":    token,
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
	}
	for _, cmd := range [][]string{nil, {"serve"}, {"healthcheck"}, {"keys", "mirror"}} {
		code, _, stderr := run(env, cmd...)
		if code != ExitError {
			t.Errorf("%v: exit %d, want %d", cmd, code, ExitError)
		}
		if !strings.Contains(stderr, "RELAY_STATIC_TOKENS:") || !strings.Contains(stderr, "RELAY_ACME:") {
			t.Errorf("%v: stderr lacks the problems: %q", cmd, stderr)
		}
		if strings.Contains(stderr, "short-secret") {
			t.Errorf("%v: stderr repeats the token", cmd)
		}
	}
}

func TestKeysMirror(t *testing.T) {
	env := plainEnv()
	if code, _, stderr := run(env, "keys", "mirror"); code != ExitError || !strings.Contains(stderr, "does not include privacypass") {
		t.Errorf("without privacypass: exit %d, %q", code, stderr)
	}
	env["RELAY_AUTH"] = "privacypass"
	env["RELAY_PUBLIC_NAME"] = "relay.example.com"
	env["RELAY_KEY_DIR"] = t.TempDir()
	if code, _, stderr := run(env, "keys", "mirror"); code != ExitError || !strings.Contains(stderr, "start the relay first") {
		t.Errorf("empty key dir: exit %d, %q", code, stderr)
	}
}

func TestWarningsAlwaysPrinted(t *testing.T) {
	env := plainEnv()
	env["RELAY_LOG"] = "off"
	cfg := loadEnv(t, env)
	var stderr bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	err := Run(ctx, cfg, &stderr, Options{Ready: func(Addrs) { cancel() }})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "otus-relay: warning: RELAY_UNSAFE_PLAINTEXT") {
		t.Errorf("warning missing with logging off: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "relay: started") {
		t.Errorf("logs written with logging off: %q", stderr.String())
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
		"issuer keys":  {map[string]string{"RELAY_AUTH": "privacypass", "RELAY_PUBLIC_NAME": "relay.example.com", "RELAY_KEY_DIR": filepath.Join(blocked, "keys")}, "key dir"},
		"logs on fail": {map[string]string{"RELAY_LISTEN_ADDR": busy.Addr().String(), "RELAY_LOG": "error", "RELAY_LOG_FORMAT": "json"}, `"msg":"relay: startup failed"`},
	} {
		t.Run(name, func(t *testing.T) {
			env := plainEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			cfg := loadEnv(t, env)
			var stderr bytes.Buffer
			err := Run(context.Background(), cfg, &stderr, Options{
				Ready:       func(Addrs) { t.Error("relay started") },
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

func TestMetricsListenerClosedOnFailure(t *testing.T) {
	ml, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	env := plainEnv()
	env["RELAY_LISTEN_ADDR"] = "256.0.0.1:1"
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

func TestServerTLS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	cfg := &config.Config{ACME: true, PublicName: "relay.example.com", ACMECacheDir: dir,
		ACMEDirectoryURL: "https://acme.invalid/directory"}
	tc, err := serverTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tc.NextProtos, []string{"http/1.1", proxy.ACMEProtocol}) || !tc.SessionTicketsDisabled {
		t.Errorf("ACME TLS config: protos %v, tickets off %v", tc.NextProtos, tc.SessionTicketsDisabled)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("ACME cache dir: %v, %v", fi, err)
	}
	if _, err := serverTLS(&config.Config{}); err == nil {
		t.Error("no TLS source was accepted")
	}
	if tc, err := serverTLS(&config.Config{UnsafePlaintext: true}); tc != nil || err != nil {
		t.Errorf("plaintext: %v, %v", tc, err)
	}
}

func TestHealthURL(t *testing.T) {
	for addr, want := range map[string]string{
		":443":            "https://127.0.0.1:443/healthz",
		"0.0.0.0:8443":    "https://127.0.0.1:8443/healthz",
		"[::]:443":        "https://127.0.0.1:443/healthz",
		"192.0.2.7:443":   "https://192.0.2.7:443/healthz",
		"[2001:db8::1]:1": "https://[2001:db8::1]:1/healthz",
		"localhost:443":   "https://localhost:443/healthz",
	} {
		got, err := healthURL(&config.Config{ListenAddr: addr})
		if err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", addr, got, err, want)
		}
	}
	if got, _ := healthURL(&config.Config{ListenAddr: ":8080", UnsafePlaintext: true}); got != "http://127.0.0.1:8080/healthz" {
		t.Errorf("plaintext: %q", got)
	}
	if _, err := healthURL(&config.Config{ListenAddr: ":0"}); err == nil {
		t.Error("port 0 was accepted")
	}
	if _, err := healthURL(&config.Config{ListenAddr: "nonsense"}); err == nil {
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
