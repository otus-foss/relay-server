// Package e2e holds the relay's end-to-end tests. They run the real relay (internal/app) in the
// test process on 127.0.0.1, with a self-signed certificate and a fake HTTPS image host, and
// talk to it with the reference client (internal/client). One test builds and runs the
// otus-relay binary; -short skips it.
//
// Run them with `make e2e`.
package e2e
