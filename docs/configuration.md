# Configuration

The relay reads its settings from environment variables. There is no config file and there are
no flags. [Self-hosting](self-hosting.md) shows where to put them for Docker and for systemd.

## Rules for all variables

- An empty value counts as unset. Spaces around a value are ignored.
- Booleans are `true`, `false`, `1` or `0`.
- Durations use Go syntax with a unit: `15s`, `10m`, `720h`. There is no unit for days.
- Lists are separated by commas.
- Sizes and counts are whole numbers. Sizes are in bytes.

The relay checks every variable at startup. If something is wrong it does not start. It reports
every problem at once, one line per problem, and each line starts with the name of the variable:

```
RELAY_KEY_ROTATION: "24h" is too short (the shortest value is 72h0m0s)
RELAY_STATIC_TOKENS: token 2 is shorter than 32 characters
```

Messages never repeat a static token. They name the entry or the line instead.

A variable that starts with `RELAY_` and is not on this page is reported as a warning, with the
closest known name: `"RELAY_AUTHH" is not a setting of the relay and is ignored. Did you mean
RELAY_AUTH?` It is a warning and not an error because Kubernetes sets variables such as
`RELAY_SERVICE_HOST` for a service named `relay`. Those names are skipped. Risky settings also
give a warning. They are marked below.

## Listener and TLS

The relay needs exactly one source for its certificate: ACME, or certificate files.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_LISTEN_ADDR` | `:443` | Address of the main listener, as `host:port`. The host may be empty for all interfaces. The port is a number from 0 to 65535. |
| `RELAY_PUBLIC_NAME` | none | The DNS name clients use for the relay, such as `relay.example.com`. No scheme, port or path, and not an IP address. Required when `RELAY_AUTH` includes `privacypass`, because tokens are bound to this name, and when `RELAY_ACME` is on, because the certificate is issued for it. There is no default: set your own name. |
| `RELAY_TLS_CERT_FILE` | none | Path of the certificate chain in PEM. Set it together with `RELAY_TLS_KEY_FILE`. |
| `RELAY_TLS_KEY_FILE` | none | Path of the private key in PEM. Set it together with `RELAY_TLS_CERT_FILE`. |
| `RELAY_ACME` | `false` | Get and renew a certificate for `RELAY_PUBLIC_NAME` with ACME. Cannot be combined with the certificate files. |
| `RELAY_ACME_EMAIL` | none | Optional contact address for the ACME account. A plain address, no display name. |
| `RELAY_ACME_CACHE_DIR` | `/var/lib/otus-relay/acme` | Where the ACME account key and the certificates are kept. Must be writable and should survive restarts. |
| `RELAY_ACME_DIRECTORY_URL` | `https://acme-v02.api.letsencrypt.org/directory` | The ACME directory. The default is Let's Encrypt production. Must be an `https://` URL. |
| `RELAY_UNSAFE_PLAINTEXT` | `false` | Listen with plain HTTP, without TLS. For tests and local development only. Cannot be combined with ACME or certificate files. Gives a warning. |

## Authentication

[The protocol](protocol.md#authentication) describes the modes.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_AUTH` | `privacypass` | The modes clients may use: `privacypass`, `static`, `none`. A list, without duplicates. `none` must stand alone. |
| `RELAY_STATIC_TOKENS` | none | The secrets for `static`, as a list. Each has 32 to 512 characters from letters, digits and `-._~+/`, and may end with `=`. |
| `RELAY_STATIC_TOKENS_FILE` | none | Path of a file with one secret per line, with the same rules. Blank lines and lines that start with `#` are skipped. At most 1 MiB. Secrets from the file and from `RELAY_STATIC_TOKENS` are used together. |
| `RELAY_ALLOW_UNAUTHENTICATED` | `false` | Must be `true` to use `none`. Without it the relay refuses to start with `none`. `none` makes the relay an open proxy, so it gives a warning. |

With `static`, at least one secret is required. If secrets are set but `RELAY_AUTH` has no
`static`, they are ignored and the relay gives a warning.

## Privacy Pass

These apply when `RELAY_AUTH` includes `privacypass`.
[The protocol](protocol.md#privacy-pass) has the details.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_KEY_DIR` | `/var/lib/otus-relay/keys` | Where the issuer keys and the lists of spent tokens are kept. Must be writable and must survive restarts. Only one relay may use a directory. |
| `RELAY_KEY_ROTATION` | `720h` (30 days) | How long a key issues tokens. At least `72h`, because a new key is published 48 hours before it is used. |
| `RELAY_KEY_MIRROR` | none | The `https://` URL where you publish your key list a second time. For information: the relay never fetches it. See [the key mirror](self-hosting.md#the-key-mirror). |
| `RELAY_SPENT_MAX` | `50000000` | The most spent tokens the relay records per key. At least 1. A key that reaches the limit cannot accept more tokens until it retires. |
| `RELAY_POW_BITS` | `22` | Proof-of-work difficulty for issuance, 0 to 32. `0` turns proof of work off. |
| `RELAY_ISSUANCE_PER_DAY` | `5000` | Tokens one client may get per rolling 24 hours. `0` means no limit, for private relays. |
| `RELAY_BATCH_MAX` | `100` | The most tokens in one batch request, 1 to 1000. |

## Tunnel limits

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_MAX_TUNNEL_BYTES` | `16777216` (16 MiB) | Bytes per tunnel, both directions together. At least 1. |
| `RELAY_TUNNEL_LIFETIME` | `60s` | The longest a tunnel may stay open. |
| `RELAY_IDLE_TIMEOUT` | `15s` | The longest a tunnel may carry no bytes either way. |
| `RELAY_HEADER_TIMEOUT` | `10s` | How long a client has to send its request after the TLS handshake. |
| `RELAY_DIAL_TIMEOUT` | `10s` | How long the relay waits for the image host to accept the connection. |
| `RELAY_MAX_TUNNELS_PER_CLIENT` | `16` | Tunnels open at once per client. A client is an IPv4 address or an IPv6 /56. At least 1. |
| `RELAY_MAX_DIALS` | `256` | DNS lookups and connection attempts in progress at once, for all clients. At least 1. |
| `RELAY_MAX_TUNNELS` | `4096` | Tunnels open at once, for all clients. At least 1. |

Every duration must be greater than zero.

## Destination rules

The relay refuses tunnels to private, local and cloud metadata addresses on its own.
[The protocol](protocol.md#destination-rules-ssrf) lists them. These variables add to that.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_SELF_ADDRS` | none | The relay's own public addresses, as a list of IP addresses or CIDRs. Tunnels to them are refused, so a tunnel cannot reach the relay or services next to it. The relay already refuses the addresses on its network interfaces. Set this when the public address is not on an interface: in a container, or behind NAT. |
| `RELAY_DENY_CIDRS` | none | More addresses to refuse, as a list of CIDRs or IP addresses. |
| `RELAY_ALLOW_CIDRS` | none | Addresses to let through although the built-in rules refuse them, as a list of CIDRs or IP addresses. For tests only. It never opens cloud metadata addresses. Gives a warning. |

A CIDR with host bits set, such as `198.51.100.77/24`, is read as its network, `198.51.100.0/24`.

## Metrics

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_METRICS_ADDR` | none (off) | Address of the metrics listener, as `host:port`, such as `127.0.0.1:9090`. Must be a loopback address (`127.0.0.1`, `[::1]` or `localhost`) unless `RELAY_METRICS_ALLOW_PUBLIC` is on. |
| `RELAY_METRICS_ALLOW_PUBLIC` | `false` | Allow a metrics address that is not loopback, such as `:9090` in a container. Firewall the port yourself. Gives a warning. |

## Logging and shutdown

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_LOG` | `off` | How much the relay logs: `off`, `error`, `info` or `debug`. At every level it logs errors and startup events at most, never client addresses, destination hosts, tokens or per-tunnel records. |
| `RELAY_LOG_FORMAT` | `text` | `text` or `json`. |
| `RELAY_SHUTDOWN_TIMEOUT` | `30s` | How long open tunnels may finish after the relay is told to stop. Greater than zero. |

## Examples

A self-hosted relay with one shared secret and a Let's Encrypt certificate:

```sh
RELAY_PUBLIC_NAME=relay.example.com
RELAY_ACME=true
RELAY_AUTH=static
RELAY_STATIC_TOKENS=<output of: openssl rand -hex 32>
```

A public relay with Privacy Pass tokens, as Otus runs `relay.otusfoss.com`:

```sh
RELAY_PUBLIC_NAME=relay.example.com
RELAY_ACME=true
RELAY_ACME_EMAIL=ops@example.com
RELAY_KEY_MIRROR=https://raw.githubusercontent.com/example/relay-keys/main/relay.example.com.json
RELAY_SELF_ADDRS=203.0.113.7,2001:db8::7
RELAY_METRICS_ADDR=127.0.0.1:9090
```

A local test relay, never on the internet:

```sh
RELAY_LISTEN_ADDR=127.0.0.1:8080
RELAY_UNSAFE_PLAINTEXT=true
RELAY_AUTH=none
RELAY_ALLOW_UNAUTHENTICATED=true
```
