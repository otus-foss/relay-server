// Command otus-relay runs the Otus image relay: a blind HTTPS CONNECT relay for Otus Mail.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "otus-relay: not implemented yet")
	os.Exit(1)
}
