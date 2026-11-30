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

type counters struct {
	reg               *metrics.Registry
	conns             *metrics.Counter
	connsRefused      *metrics.Counter
	handshakeFailures *metrics.Counter
	headFailures      *metrics.Counter
	httpRequests      *metrics.Counter
	panics            *metrics.Counter
	opened            *metrics.Counter
	bytesUp           *metrics.Counter
	bytesDown         *metrics.Counter
}

func newCounters(r *metrics.Registry) *counters {
	c := &counters{
		reg:               r,
		conns:             r.Counter("relay_connections_total", "Connections accepted."),
		connsRefused:      r.Counter("relay_connections_refused_total", "Connections closed at accept because the server was full."),
		handshakeFailures: r.Counter("relay_tls_handshake_failures_total", "TLS handshakes that failed or timed out."),
		headFailures:      r.Counter("relay_request_head_failures_total", "Connections closed before a full request head arrived."),
		httpRequests:      r.Counter("relay_http_requests_total", "Plain HTTP requests (not CONNECT) received."),
		panics:            r.Counter("relay_panics_total", "Panics recovered in connection handlers."),
		opened:            r.Counter("relay_tunnels_opened_total", "Tunnels opened (200 sent)."),
		bytesUp:           r.CounterWith("relay_tunnel_bytes_total", "Bytes copied through tunnels.", "direction", "client_to_upstream"),
		bytesDown:         r.CounterWith("relay_tunnel_bytes_total", "Bytes copied through tunnels.", "direction", "upstream_to_client"),
	}
	// Create every series up front so they show as 0 instead of missing.
	for _, reason := range []string{reasonBadRequest, reasonPort, reasonRateLimited, reasonOverloaded,
		reasonUnauthorized, reasonAuthUnavailable, reasonForbiddenAddr, reasonUnreachable,
		reasonTimeout, reasonHTTP} {
		c.refused(reason)
	}
	for _, reason := range []string{reasonDone, reasonBytes, reasonIdle, reasonLifetime, reasonNotTLS,
		reasonError, reasonShutdown} {
		c.closed(reason)
	}
	return c
}

// refused returns the refusal counter for a fixed reason.
func (c *counters) refused(reason string) *metrics.Counter {
	return c.reg.CounterWith("relay_requests_refused_total", "Requests answered with an error status, by reason.", "reason", reason)
}

// closed returns the close counter for a fixed reason.
func (c *counters) closed(reason string) *metrics.Counter {
	return c.reg.CounterWith("relay_tunnels_closed_total", "Tunnels closed, by reason.", "reason", reason)
}
