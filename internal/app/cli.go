package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/otus-foss/relay-server/internal/config"
	"github.com/otus-foss/relay-server/internal/privacypass"
	"github.com/otus-foss/relay-server/internal/proxyproto"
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
  healthcheck    Ask the relay running on this machine for /healthz. Reads only
                 RELAY_LISTEN_ADDR, RELAY_PROXY_PROTOCOL_FROM, RELAY_PUBLIC_NAME and
                 RELAY_UNSAFE_PLAINTEXT.
                 Exit status 0 when it answers 200, else 1.
  keys mirror    Print the key mirror document (Privacy Pass): the file the relay keeps in
                 RELAY_KEY_DIR, or, without it, one computed from the keys there with
                 RELAY_KEY_ROTATION and RELAY_BATCH_MAX. Reads only these three settings.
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

// loadConfig reads the configuration. It prints the warnings to stderr, then every problem, one
// per line. With an invalid configuration the warnings are the hints about unknown variables,
// which often explain a missing setting.
func loadConfig(env Env) (*config.Config, bool) {
	cfg, warnings, err := config.LoadEnviron(env.Environ)
	for _, w := range warnings {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: warning: "+w)
	}
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, err)
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: the configuration is not valid; docs/configuration.md lists every setting")
		return nil, false
	}
	return cfg, true
}

func serve(ctx context.Context, env Env) int {
	cfg, ok := loadConfig(env)
	if !ok {
		return ExitError
	}
	if err := Run(ctx, cfg, env.Stderr, Options{Version: env.Version}); err != nil {
		// With logging on, Run has logged the error already.
		if _, on := cfg.LogLevel.Slog(); !on {
			_, _ = fmt.Fprintln(env.Stderr, "otus-relay:", err)
		}
		return ExitError
	}
	return ExitOK
}

// healthcheck reads only the settings it needs, so it runs where the rest cannot be read, such as
// a transient systemd unit without the service's credentials. It prints no warnings: Docker runs
// it every 30 seconds and keeps its output, and serve has printed them once already.
func healthcheck(ctx context.Context, env Env) int {
	h, err := config.HealthFromEnv(environGetenv(env.Environ))
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, err)
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: healthcheck: the settings are not valid; docs/configuration.md lists them")
		return ExitError
	}
	ctx, cancel := context.WithTimeout(ctx, HealthcheckTimeout)
	defer cancel()
	if err := checkHealth(ctx, h); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: healthcheck:", err)
		return ExitError
	}
	return ExitOK
}

// healthURL returns the /healthz URL of the main listener on this machine: the listen host, or
// loopback when the relay listens on all interfaces (::1 for [::], else 127.0.0.1).
func healthURL(h config.HealthSettings) (string, error) {
	host, port, err := net.SplitHostPort(h.ListenAddr)
	if err != nil {
		return "", err
	}
	if port == "0" {
		return "", errors.New("RELAY_LISTEN_ADDR has port 0, so the port is not known")
	}
	a, err := netip.ParseAddr(host)
	switch {
	case host == "":
		host = "127.0.0.1"
	case err == nil && a.IsUnspecified() && a.Is6():
		host = "::1"
	case err == nil && a.IsUnspecified():
		host = "127.0.0.1"
	}
	scheme := "https"
	if h.UnsafePlaintext {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + HealthPath, nil
}

// checkHealth asks the local relay for /healthz. It is a liveness probe of this machine's own
// listener, so it skips certificate checks: the certificate may come from ACME staging, or not
// be issued yet for an IP address. It sends RELAY_PUBLIC_NAME as the server name, so ACME mode
// finds its certificate.
func checkHealth(ctx context.Context, h config.HealthSettings) error {
	u, err := healthURL(h)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		Proxy:       nil, // never through an HTTP(S)_PROXY from the environment
		DialContext: dialHealth(h.ProxyProtocolFrom),
		TLSClientConfig: &tls.Config{
			ServerName:         h.PublicName,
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

// dialHealth connects to the relay. When the relay expects a PROXY header from the address the
// probe connects from, as when a TLS router on the same machine is trusted through loopback, the
// probe sends a LOCAL header first: without one the relay would close the connection.
func dialHealth(trusted []netip.Prefix) func(context.Context, string, string) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		local, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok || !proxyproto.Trusts(trusted, local.AddrPort().Addr()) {
			return c, nil
		}
		if _, err := c.Write(proxyproto.LocalHeader); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
}

// keysMirror prints the key mirror document: the file the relay keeps in RELAY_KEY_DIR, which it
// computes with its own settings, or, for a key dir without it (a relay that has not run this
// version yet), a document computed here with RELAY_KEY_ROTATION and RELAY_BATCH_MAX. It reads these three variables and nothing else, so it
// works next to a running relay in a shell without the relay's other settings, such as a static
// tokens file only the service can read. Stderr says which source it used.
func keysMirror(env Env) int {
	getenv := environGetenv(env.Environ)
	m, err := config.MirrorFromEnv(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, err)
		_, _ = fmt.Fprintln(env.Stderr, "otus-relay: keys mirror: the settings are not valid; docs/configuration.md lists them")
		return ExitError
	}
	path := filepath.Join(m.KeyDir, privacypass.MirrorFileName)
	doc, err := os.ReadFile(path) //nolint:gosec // a fixed name in the configured key dir
	switch {
	case err == nil:
		var d privacypass.Directory
		if err := json.Unmarshal(doc, &d); err != nil || len(d.TokenKeys) == 0 {
			_, _ = fmt.Fprintf(env.Stderr, "otus-relay: keys mirror: %s is not a key mirror document; "+
				"restart the relay to write it again\n", path)
			return ExitError
		}
		_, _ = fmt.Fprintf(env.Stderr, "otus-relay: keys mirror: printing %s, which the relay keeps "+
			"up to date with its own settings\n", path)
	case errors.Is(err, fs.ErrNotExist):
		doc, err = privacypass.ExportMirror(privacypass.Config{
			KeyDir:   m.KeyDir,
			Rotation: m.KeyRotation,
			BatchMax: m.BatchMax,
		})
		if err != nil {
			_, _ = fmt.Fprintln(env.Stderr, "otus-relay: keys mirror:", err)
			return ExitError
		}
		how := "as set here"
		if strings.TrimSpace(getenv("RELAY_KEY_ROTATION")) == "" {
			how = "the default, as RELAY_KEY_ROTATION is not set here; set it as for the relay"
		}
		_, _ = fmt.Fprintf(env.Stderr, "otus-relay: keys mirror: %s is missing, so the document was computed "+
			"from the keys with RELAY_KEY_ROTATION=%s (%s)\n", path, m.KeyRotation, how)
	default:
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
