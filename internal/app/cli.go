package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/otus-foss/relay-server/internal/config"
	"github.com/otus-foss/relay-server/internal/privacypass"
)

// Exit codes of the otus-relay command.
const (
	ExitOK    = 0
	ExitError = 1 // startup failed, bad configuration, unhealthy, or the command failed
	ExitUsage = 2 // unknown command or arguments
)

// HealthcheckTimeout bounds the healthcheck command. The Docker HEALTHCHECK allows 5 seconds.
const HealthcheckTimeout = 4 * time.Second

const usage = `Usage: otus-relay [command]

The Otus image relay: a blind HTTPS CONNECT relay for Otus Mail. Settings come from RELAY_
environment variables; docs/configuration.md lists them.

Commands:
  serve          Run the relay. The default when no command is given.
  healthcheck    Ask the relay running on this machine for /healthz, with the same settings.
                 Exit status 0 when it answers 200, else 1.
  keys mirror    Print the key mirror document for the keys in RELAY_KEY_DIR (Privacy Pass).
                 Reads only RELAY_KEY_DIR, RELAY_KEY_ROTATION and RELAY_BATCH_MAX.
                 Read-only; works while the relay runs.
  version        Print the version.
  help           Print this help.

Exit status: 0 success, 1 failure, 2 usage error.
`

// Env is what Main needs from the process.
type Env struct {
	Args    []string // command line arguments without the program name
	Environ []string // such as os.Environ()
	Stdout  io.Writer
	Stderr  io.Writer
	Version string
}

// Main runs the otus-relay command and returns its exit status. ctx ends the serve command;
// cmd/otus-relay cancels it on SIGINT and SIGTERM.
func Main(ctx context.Context, env Env) int {
	args := env.Args
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		if len(args) != 0 {
			return usageError(env, "serve takes no arguments")
		}
		return serve(ctx, env)
	case "healthcheck":
		if len(args) != 0 {
			return usageError(env, "healthcheck takes no arguments")
		}
		return healthcheck(ctx, env)
	case "keys":
		if len(args) != 1 || args[0] != "mirror" {
			return usageError(env, `the keys command needs "mirror"`)
		}
		return keysMirror(env)
	case "version", "-version", "--version":
		_, _ = fmt.Fprintln(env.Stdout, env.Version)
		return ExitOK
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(env.Stdout, usage)
		return ExitOK
	}
	return usageError(env, fmt.Sprintf("unknown command %q", cmd))
}

func usageError(env Env, msg string) int {
	_, _ = fmt.Fprintf(env.Stderr, "otus-relay: %s\n\n%s", msg, usage)
	return ExitUsage
}

// loadConfig reads the configuration. It prints the warnings to stderr, unless quiet is set and
// the configuration is valid, then every problem, one per line. With an invalid configuration
// the warnings are the hints about unknown variables, which often explain a missing setting.
func loadConfig(env Env, quiet bool) (*config.Config, bool) {
	cfg, warnings, err := config.LoadEnviron(env.Environ)
	if err != nil || !quiet {
		for _, w := range warnings {
			_, _ = fmt.Fprintln(env.Stderr, "otus-relay: warning: "+w)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, err)
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: the configuration is not valid; docs/configuration.md lists every setting")
		return nil, false
	}
	return cfg, true
}

func serve(ctx context.Context, env Env) int {
	cfg, ok := loadConfig(env, false)
	if !ok {
		return ExitError
	}
	if err := Run(ctx, cfg, env.Stderr, Options{Version: env.Version}); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay:", err)
		return ExitError
	}
	return ExitOK
}

// healthcheck keeps quiet about warnings of a valid configuration: Docker runs it every 30
// seconds and keeps its output, and serve has printed them once already.
func healthcheck(ctx context.Context, env Env) int {
	cfg, ok := loadConfig(env, true)
	if !ok {
		return ExitError
	}
	ctx, cancel := context.WithTimeout(ctx, HealthcheckTimeout)
	defer cancel()
	if err := checkHealth(ctx, cfg); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: healthcheck:", err)
		return ExitError
	}
	return ExitOK
}

// healthURL returns the /healthz URL of the main listener on this machine: the listen host, or
// 127.0.0.1 when the relay listens on all interfaces.
func healthURL(cfg *config.Config) (string, error) {
	host, port, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	if port == "0" {
		return "", errors.New("RELAY_LISTEN_ADDR has port 0, so the port is not known")
	}
	if a, err := netip.ParseAddr(host); host == "" || (err == nil && a.IsUnspecified()) {
		host = "127.0.0.1"
	}
	scheme := "https"
	if cfg.UnsafePlaintext {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + HealthPath, nil
}

// checkHealth asks the local relay for /healthz. It is a liveness probe of this machine's own
// listener, so it skips certificate checks: the certificate may come from ACME staging, or not
// be issued yet for an IP address. It sends RELAY_PUBLIC_NAME as the server name, so ACME mode
// finds its certificate.
func checkHealth(ctx context.Context, cfg *config.Config) error {
	u, err := healthURL(cfg)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		Proxy: nil, // never through an HTTP(S)_PROXY from the environment
		TLSClientConfig: &tls.Config{
			ServerName:         cfg.PublicName,
			InsecureSkipVerify: true, //nolint:gosec // liveness probe of the relay's own local listener, see above
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
		},
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<10))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", HealthPath, res.StatusCode)
	}
	return nil
}

// keysMirror prints the key mirror document. It reads RELAY_KEY_DIR, RELAY_KEY_ROTATION and
// RELAY_BATCH_MAX and nothing else, so it works next to a running relay in a shell without the
// relay's other settings, such as a static tokens file only the service can read.
func keysMirror(env Env) int {
	m, err := config.MirrorFromEnv(environGetenv(env.Environ))
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, err)
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: keys mirror: the settings are not valid; docs/configuration.md lists them")
		return ExitError
	}
	doc, err := privacypass.ExportMirror(privacypass.Config{
		KeyDir:   m.KeyDir,
		Rotation: m.KeyRotation,
		BatchMax: m.BatchMax,
	})
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: keys mirror:", err)
		return ExitError
	}
	if _, err := env.Stdout.Write(doc); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: keys mirror:", err)
		return ExitError
	}
	return ExitOK
}

// environGetenv returns a getenv for environ ("NAME=value" entries). The last entry of a name
// wins, as with os.Getenv.
func environGetenv(environ []string) func(string) string {
	m := make(map[string]string, len(environ))
	for _, kv := range environ {
		if name, value, ok := strings.Cut(kv, "="); ok {
			m[name] = value
		}
	}
	return func(name string) string { return m[name] }
}
