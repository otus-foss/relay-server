package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Dial errors. They never wrap the underlying error, because that names the destination.
var (
	// ErrResolve means the name did not resolve to any address. The relay answers 502.
	ErrResolve = errors.New("netguard: name did not resolve")
	// ErrUnreachable means every address refused or could not be reached. The relay answers 502.
	ErrUnreachable = errors.New("netguard: destination unreachable")
	// ErrTimeout means the lookup and connect took longer than the dial timeout. The relay
	// answers 504.
	ErrTimeout = errors.New("netguard: connect timed out")
)

const (
	// DefaultPort is the only port tunnels go to.
	DefaultPort = 443
	// DefaultTimeout bounds the DNS lookup and connect together.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxAddrs is how many resolved addresses one dial tries at most.
	DefaultMaxAddrs = 8
	// minAttempt is the least time one address gets while others are left to try, as in net.
	minAttempt = 2 * time.Second
)

// Resolver looks up the addresses of a host name. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens TCP connections to public addresses only. The zero value is ready to use: a nil
// Policy applies the built-in rules only, and every other field has a default.
//
// A name that resolves to any refused address is refused as a whole (ErrForbidden) before any
// connect, instead of trying only the allowed addresses. A legitimate image host has no reason to
// publish a private address, and refusing outright gives an attacker who mixes records no partial
// success and no timing signal about internal hosts. The Control hook still checks every connect,
// so DNS rebinding between lookup and connect cannot bypass the rules.
type Dialer struct {
	Policy *Policy
	// Resolver defaults to a pure-Go net.Resolver.
	Resolver Resolver
	// Timeout bounds lookup and connect together. Default DefaultTimeout.
	Timeout time.Duration
	// Port to connect to. Default DefaultPort. Tests use the port of a local fake upstream.
	Port uint16
	// MaxAddrs caps how many resolved addresses are tried. Default DefaultMaxAddrs.
	MaxAddrs int
}

var defaultResolver = &net.Resolver{PreferGo: true}

// Dial connects to host, a DNS name or an IP literal (IPv6 without brackets), on the configured
// port. Errors are ErrForbidden, ErrResolve, ErrUnreachable or ErrTimeout, nothing else.
func (d *Dialer) Dial(ctx context.Context, host string) (net.Conn, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	found, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	// Check the addresses as resolved: Check refuses a zone before it unmaps, and Unmap would
	// drop the zone of an IPv4-mapped address. Only the address to dial is unmapped.
	addrs := make([]netip.Addr, 0, len(found))
	seen := make(map[netip.Addr]bool, len(found))
	for _, a := range found {
		if d.Policy.Check(a) != nil {
			return nil, ErrForbidden
		}
		if a = a.Unmap(); !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	limit := d.MaxAddrs
	if limit <= 0 {
		limit = DefaultMaxAddrs
	}
	if len(addrs) > limit {
		addrs = addrs[:limit]
	}

	port := d.Port
	if port == 0 {
		port = DefaultPort
	}
	nd := net.Dialer{Control: d.control(port)}
	var lastErr error
	for i, a := range addrs {
		conn, err := d.dialOne(ctx, &nd, netip.AddrPortFrom(a, port), len(addrs)-i)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if errors.Is(err, ErrForbidden) || ctx.Err() != nil {
			break
		}
	}
	return nil, classify(ctx, lastErr)
}

func (d *Dialer) dialOne(ctx context.Context, nd *net.Dialer, ap netip.AddrPort, left int) (net.Conn, error) {
	if left > 1 {
		if deadline, ok := ctx.Deadline(); ok {
			share := time.Until(deadline) / time.Duration(left)
			if share < minAttempt {
				share = minAttempt
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, share)
			defer cancel()
		}
	}
	return nd.DialContext(ctx, "tcp", ap.String())
}

func (d *Dialer) control(port uint16) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Port() != port || ap.Addr().Zone() != "" {
			return ErrForbidden
		}
		return d.Policy.Control(network, address, c)
	}
}

// resolve returns the addresses of host as found, not unmapped, zones included, so the caller's
// Check sees exactly what the resolver returned.
func (d *Dialer) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	if host == "" || strings.ContainsAny(host, "%:/[] ") {
		return nil, ErrResolve
	}
	r := d.Resolver
	if r == nil {
		r = defaultResolver
	}
	// A trailing dot makes the name fully qualified, so resolv.conf search domains never apply.
	name := host
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	found, err := r.LookupNetIP(ctx, "ip", name)
	if err != nil {
		// Only the dial timeout is a timeout (504), as in classify. A caller that cancelled
		// gets an ordinary failure.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, ErrResolve
	}
	if len(found) == 0 {
		return nil, ErrResolve
	}
	return found, nil
}

// classify turns a dial error into one of the package's errors.
func classify(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case err == nil:
		return ErrUnreachable
	case errors.Is(err, ErrForbidden):
		return ErrForbidden
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return ErrTimeout
	case errors.As(err, &ne) && ne.Timeout():
		return ErrTimeout
	}
	return ErrUnreachable
}
