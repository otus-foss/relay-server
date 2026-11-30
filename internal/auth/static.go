package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"unicode"
)

// Static admits `Proxy-Authorization: Bearer <secret>` for any of a fixed list of secrets. The
// secret is compared in constant time against every configured secret, without stopping at the
// first match, so timing tells neither which secret matched nor how much of one did.
type Static struct {
	digests [][sha256.Size]byte
}

// NewStatic returns a Static for secrets. It needs at least one secret, and each must be
// non-empty and free of whitespace and control characters: such a secret could never arrive in a
// Bearer credential, so it is a configuration mistake.
func NewStatic(secrets []string) (*Static, error) {
	if len(secrets) == 0 {
		return nil, errors.New("auth: static mode needs at least one secret")
	}
	s := &Static{digests: make([][sha256.Size]byte, len(secrets))}
	for i, secret := range secrets {
		if secret == "" {
			return nil, errors.New("auth: static secrets must not be empty")
		}
		if strings.IndexFunc(secret, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			// The error never quotes the secret.
			return nil, errors.New("auth: static secrets must not contain whitespace or control characters")
		}
		s.digests[i] = sha256.Sum256([]byte(secret))
	}
	return s, nil
}

// Authenticate implements Authenticator.
func (s *Static) Authenticate(_ context.Context, value string) error {
	token, ok := bearer(value)
	if !ok {
		return ErrUnauthorized
	}
	// Comparing fixed-size digests keeps the secret's length out of the timing too.
	got := sha256.Sum256([]byte(token))
	match := 0
	for i := range s.digests {
		match |= subtle.ConstantTimeCompare(got[:], s.digests[i][:])
	}
	if match != 1 {
		return ErrUnauthorized
	}
	return nil
}

// Challenges implements Authenticator.
func (s *Static) Challenges() []string { return []string{"Bearer"} }

// bearer returns the token of a "Bearer <token>" credential. The scheme is case-insensitive.
func bearer(value string) (string, bool) {
	scheme, rest, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token := strings.TrimLeft(rest, " ")
	if token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// None admits every request. Use it only for local tests, behind
// RELAY_ALLOW_UNAUTHENTICATED=true.
type None struct{}

// Authenticate implements Authenticator.
func (None) Authenticate(context.Context, string) error { return nil }

// Challenges implements Authenticator.
func (None) Challenges() []string { return nil }

// Chain tries several authenticators in order. The first that admits the request wins.
type Chain []Authenticator

// Authenticate implements Authenticator. When none admits the request it returns ErrUnavailable
// if any member returned something other than ErrUnauthorized, else ErrUnauthorized.
func (c Chain) Authenticate(ctx context.Context, value string) error {
	unavailable := false
	for _, a := range c {
		err := a.Authenticate(ctx, value)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrUnauthorized) {
			unavailable = true
		}
	}
	if unavailable {
		return ErrUnavailable
	}
	return ErrUnauthorized
}

// Challenges implements Authenticator: every member's challenges, in order.
func (c Chain) Challenges() []string {
	var out []string
	for _, a := range c {
		out = append(out, a.Challenges()...)
	}
	return out
}
