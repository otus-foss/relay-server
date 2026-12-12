package proxy

import "github.com/otus-foss/relay-server/internal/metrics"

// Refusal reasons, the label values of relay_requests_refused_total.
const (
	reasonBadRequest      = "bad_request"
	reasonPort            = "forbidden_port"
	reasonRateLimited     = "rate_limited"
	reasonOverloaded      = "overloaded"
	reasonUnauthorized    = "unauthorized"
	reasonAuthUnavailable = "auth_unavailable"
	reasonForbiddenAddr   = "forbidden_address"
	reasonUnreachable     = "unreachable"
	reasonTimeout         = "timeout"
	reasonHTTP            = "http_error"
)

// Close reasons, the label values of relay_tunnels_closed_total.
const (
	reasonDone     = "done"
	reasonBytes    = "byte_limit"
	reasonIdle     = "idle"
	reasonLifetime = "lifetime"
	reasonNotTLS   = "not_tls"
	reasonError    = "error"
	reasonShutdown = "shutdown"
)

// refuseReasons and closeReasons are every label value the server uses. Their series exist from
// the start, so they show as 0 instead of missing.
var (
	refuseReasons = []string{reasonBadRequest, reasonPort, reasonRateLimited, reasonOverloaded,
		reasonUnauthorized, reasonAuthUnavailable, reasonForbiddenAddr, reasonUnreachable,
		reasonTimeout, reasonHTTP}
	closeReasons = []string{reasonDone, reasonBytes, reasonIdle, reasonLifetime, reasonNotTLS,
		reasonError, reasonShutdown}
)

type counters struct {
	conns             *metrics.Counter
	connsRefused      *metrics.Counter
	handshakeFailures *metrics.Counter
	proxyHeaderFails  *metrics.Counter
	headFailures      *metrics.Counter
	httpRequests      *metrics.Counter
	panics            *metrics.Counter
	opened            *metrics.Counter
	bytesUp           *metrics.Counter
	bytesDown         *metrics.Counter
	// Read-only after newCounters, so lookups need no lock.
	refusedBy map[string]*metrics.Counter
	closedBy  map[string]*metrics.Counter
}

func newCounters(r *metrics.Registry) *counters {
	c := &counters{
		conns:             r.Counter("relay_connections_total", "Connections accepted."),
		connsRefused:      r.Counter("relay_connections_refused_total", "Connections closed at accept because the server was full."),
		handshakeFailures: r.Counter("relay_tls_handshake_failures_total", "TLS handshakes that failed or timed out."),
		proxyHeaderFails:  r.Counter("relay_proxy_header_failures_total", "Connections from a trusted router without a valid PROXY v2 header."),
		headFailures:      r.Counter("relay_request_head_failures_total", "Connections closed before a full request head arrived."),
		httpRequests:      r.Counter("relay_http_requests_total", "Plain HTTP requests (not CONNECT) received."),
		panics:            r.Counter("relay_panics_total", "Panics recovered in connection handlers."),
		opened:            r.Counter("relay_tunnels_opened_total", "Tunnels opened (200 sent)."),
		bytesUp:           r.CounterWith("relay_tunnel_bytes_total", "Bytes copied through tunnels.", "direction", "client_to_upstream"),
		bytesDown:         r.CounterWith("relay_tunnel_bytes_total", "Bytes copied through tunnels.", "direction", "upstream_to_client"),
		refusedBy:         make(map[string]*metrics.Counter, len(refuseReasons)),
		closedBy:          make(map[string]*metrics.Counter, len(closeReasons)),
	}
	for _, reason := range refuseReasons {
		c.refusedBy[reason] = r.CounterWith("relay_requests_refused_total", "Requests answered with an error status, by reason.", "reason", reason)
	}
	for _, reason := range closeReasons {
		c.closedBy[reason] = r.CounterWith("relay_tunnels_closed_total", "Tunnels closed, by reason.", "reason", reason)
	}
	return c
}

// refused returns the refusal counter for one of the fixed reasons. An unknown reason is a
// programming error and panics.
func (c *counters) refused(reason string) *metrics.Counter { return mustCounter(c.refusedBy, reason) }

// closed returns the close counter for one of the fixed reasons. An unknown reason is a
// programming error and panics.
func (c *counters) closed(reason string) *metrics.Counter { return mustCounter(c.closedBy, reason) }

func mustCounter(m map[string]*metrics.Counter, reason string) *metrics.Counter {
	ctr, ok := m[reason]
	if !ok {
		// The reason is a constant from this package, never request data.
		panic("proxy: unknown metrics reason " + reason)
	}
	return ctr
}
