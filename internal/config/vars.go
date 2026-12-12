package config

import (
	"slices"
	"strings"
)

// Vars lists every variable Load reads, in the order docs/configuration.md describes them.
var Vars = []string{
	"RELAY_LISTEN_ADDR",
	"RELAY_PROXY_PROTOCOL_FROM",
	"RELAY_PUBLIC_NAME",
	"RELAY_TLS_CERT_FILE",
	"RELAY_TLS_KEY_FILE",
	"RELAY_ACME",
	"RELAY_ACME_EMAIL",
	"RELAY_ACME_CACHE_DIR",
	"RELAY_ACME_DIRECTORY_URL",
	"RELAY_UNSAFE_PLAINTEXT",
	"RELAY_UNSAFE_PUBLIC_LISTENER",
	"RELAY_AUTH",
	"RELAY_STATIC_TOKENS",
	"RELAY_STATIC_TOKENS_FILE",
	"RELAY_ALLOW_UNAUTHENTICATED",
	"RELAY_KEY_DIR",
	"RELAY_KEY_ROTATION",
	"RELAY_KEY_MIRROR",
	"RELAY_SPENT_MAX",
	"RELAY_POW_BITS",
	"RELAY_ISSUANCE_PER_DAY",
	"RELAY_BATCH_MAX",
	"RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE",
	"RELAY_UNSAFE_KEY_RESET",
	"RELAY_MAX_TUNNEL_BYTES",
	"RELAY_TUNNEL_LIFETIME",
	"RELAY_IDLE_TIMEOUT",
	"RELAY_HEADER_TIMEOUT",
	"RELAY_DIAL_TIMEOUT",
	"RELAY_MAX_TUNNELS_PER_CLIENT",
	"RELAY_MAX_DIALS",
	"RELAY_MAX_TUNNELS",
	"RELAY_SELF_ADDRS",
	"RELAY_DENY_CIDRS",
	"RELAY_ALLOW_CIDRS",
	"RELAY_METRICS_ADDR",
	"RELAY_METRICS_ALLOW_PUBLIC",
	"RELAY_LOG",
	"RELAY_LOG_FORMAT",
	"RELAY_SHUTDOWN_TIMEOUT",
}

// UnknownVars returns one warning for each RELAY_ variable in environ ("NAME=value" entries,
// as from os.Environ) that the relay does not know, with the closest known name when there is
// one. A misspelled name would otherwise leave its setting at the default without a word. The
// warnings hold names only, never values.
//
// Unknown names are warnings and not errors because Kubernetes sets variables such as
// RELAY_SERVICE_HOST and RELAY_PORT_443_TCP for a service named "relay". Those are skipped.
func UnknownVars(environ []string) []string {
	var names []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "RELAY_") || slices.Contains(Vars, name) ||
			isServiceLink(name) || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]string, 0, len(names))
	for _, name := range names {
		// The name is quoted: it comes from the environment and may hold anything.
		msg := echo(name) + " is not a setting of the relay and is ignored."
		if near := nearest(name); near != "" {
			msg += " Did you mean " + near + "?"
		}
		out = append(out, msg)
	}
	return out
}

// isServiceLink reports whether name is one Kubernetes or Docker sets for a service or a
// linked container called "relay".
func isServiceLink(name string) bool {
	return name == "RELAY_SERVICE_HOST" || name == "RELAY_PORT" || name == "RELAY_NAME" ||
		strings.HasPrefix(name, "RELAY_SERVICE_PORT") || strings.HasPrefix(name, "RELAY_PORT_")
}

// nearest returns the known variable closest to name, or "" when none is close.
func nearest(name string) string {
	best, bestDist := "", 3
	for _, v := range Vars {
		if d := editDistance(name, v); d < bestDist {
			best, bestDist = v, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
