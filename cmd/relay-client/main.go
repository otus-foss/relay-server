// Command relay-client fetches one URL through an Otus relay, the way the app does: it fetches a
// Privacy Pass token (or uses a static secret), opens a tunnel, runs TLS with the image host inside
// it, and reports the HTTP status and body size. It is a test and debugging tool.
//
//	relay-client -relay relay.otusfoss.com:443 -url https://example.com/
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/otus-foss/relay-server/internal/client"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "relay-client:", err)
		os.Exit(1)
	}
}

func run() error {
	relay := flag.String("relay", "", "relay address, host:port")
	name := flag.String("relay-name", "", "relay public name (TLS server name and token issuer); default: the host of -relay")
	caFile := flag.String("ca", "", "PEM file with the CA certificates that verify the relay (default: system roots)")
	insecure := flag.Bool("insecure-skip-verify", false, "do not verify the relay's certificate (tests only)")
	static := flag.String("static-token", "", "use this static secret (Bearer) instead of Privacy Pass")
	target := flag.String("url", "", "https URL to fetch through the relay")
	timeout := flag.Duration("timeout", 2*time.Minute, "overall timeout")
	maxBody := flag.Int64("max-body", 16<<20, "most body bytes to read")
	flag.Parse()

	if *relay == "" || *target == "" {
		flag.Usage()
		return errors.New("-relay and -url are required")
	}
	if *name == "" {
		host, _, err := net.SplitHostPort(*relay)
		if err != nil {
			return fmt.Errorf("-relay: %w", err)
		}
		*name = host
	}
	cfg := client.Config{RelayAddr: *relay, RelayName: *name, InsecureSkipVerify: *insecure}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("-ca: no certificates found")
		}
		cfg.RootCAs = pool
	}
	cfg.TargetTLS = &tls.Config{MinVersion: tls.VersionTLS12}
	c, err := client.New(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	authz := ""
	if *static != "" {
		authz = client.BearerAuthorization(*static)
	} else {
		start := time.Now()
		toks, err := c.FetchTokens(ctx, 1)
		if err != nil {
			return fmt.Errorf("fetch token: %w", err)
		}
		fmt.Printf("token fetched in %v\n", time.Since(start).Round(time.Millisecond))
		authz = toks[0].AuthorizationValue()
	}
	res, err := c.Get(ctx, authz, *target, *maxBody)
	if err != nil {
		return fmt.Errorf("get: %w", err)
	}
	fmt.Printf("status %d, %d bytes\n", res.Status, res.Bytes)
	return nil
}
