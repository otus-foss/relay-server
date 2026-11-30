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
// request and after its port and concurrency checks, and before any DNS lookup or dial, so a
// refusal that does not depend on the destination never spends a token.
type Authenticator interface {
	// Authenticate returns nil when the credential admits one tunnel. A single-use credential is
	// consumed atomically before Authenticate returns nil, so two concurrent requests with the
	// same token can never both succeed. A consumed credential is never refunded, even when the
	// dial fails afterwards or ctx was cancelled.
	//
	// Any non-nil error denies the request. ErrUnauthorized (possibly wrapped) means 407; every
	// other error, including ErrUnavailable and ctx errors, means 503.
	// value is the raw header value, possibly empty. Implementations must not log it or put it in
	// an error.
	Authenticate(ctx context.Context, value string) error

	// Challenges returns the Proxy-Authenticate header values to send with a 407, one per value.
	// It may return nil.
	Challenges() []string
}
