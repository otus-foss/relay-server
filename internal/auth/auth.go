// Package auth defines how the relay checks the Proxy-Authorization header of a CONNECT request.
package auth

import (
	"context"
	"errors"
)

// ErrUnauthorized means the credential is missing, malformed, unknown or already spent. The relay
// answers 407 and never says which.
var ErrUnauthorized = errors.New("auth: unauthorized")

// ErrUnavailable means the authenticator cannot decide right now, for example because its
// spent-token store failed. The relay answers 503.
var ErrUnavailable = errors.New("auth: unavailable")

// Authenticator checks one Proxy-Authorization header value. The relay calls it after parsing the
// request and before any DNS lookup or dial.
type Authenticator interface {
	// Authenticate returns nil when the credential admits one tunnel. A single-use credential is
	// consumed atomically before Authenticate returns nil, so two concurrent requests with the
	// same token can never both succeed. It returns ErrUnauthorized or ErrUnavailable otherwise.
	// value is the raw header value, possibly empty. Implementations must not log it.
	Authenticate(ctx context.Context, value string) error

	// Challenges returns the Proxy-Authenticate header values to send with a 407, one per value.
	// It may return nil.
	Challenges() []string
}
