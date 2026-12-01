// Command otus-relay runs the Otus image relay: a blind HTTPS CONNECT relay for Otus Mail.
// `otus-relay help` lists its commands; docs/configuration.md lists its settings.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/otus-foss/relay-server/internal/app"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		// After the first signal, a second one stops the relay at once.
		<-ctx.Done()
		stop()
	}()
	code := app.Main(ctx, app.Env{
		Args:    os.Args[1:],
		Environ: os.Environ(),
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Version: version,
	})
	stop()
	os.Exit(code)
}
