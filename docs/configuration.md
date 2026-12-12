# Configuration

The relay reads its settings from environment variables. There is no config file and there are
no flags. [Self-hosting](self-hosting.md) shows where to put them for Docker and for systemd.

## Rules for all variables

- An empty value counts as unset. Spaces around a value are ignored.
- Booleans are `true`, `false`, `1` or `0`.
- Durations use Go syntax with a unit: `15s`, `10m`, `720h`. There is no unit for days. The
  shortest duration is `1ms`.
- Lists are separated by commas.
- Sizes and counts are whole numbers. Sizes are in bytes.

The relay checks every variable at startup. If something is wrong it does not start. It reports
every problem at once, one line per problem, and each line starts with the name of the variable:

```
RELAY_KEY_ROTATION: "24h" is too short (the shortest value is 72h0m0s)
RELAY_STATIC_TOKENS: token 2 is shorter than 32 characters
```

Messages never repeat a static token. They name the entry or the line instead. They also never
repeat the path in `RELAY_STATIC_TOKENS_FILE` or a URL, because a secret pasted into the wrong
variable, or a URL with a password, would end up in the system journal.

Problems and warnings go to standard error even when logging is off (`RELAY_LOG=off`), and a
relay with a problem exits with status 1.

A variable that starts with `RELAY_` and is not on this page is reported as a warning, with the
closest known name: `"RELAY_AUTHH" is not a setting of the relay and is ignored. Did you mean
RELAY_AUTH?` It is a warning and not an error because Kubernetes sets variables such as
`RELAY_SERVICE_HOST` for a service named `relay`. Those names are skipped. The relay prints
these warnings also when it refuses to start, since a misspelled name is often the reason a
required setting is missing. Risky settings also give a warning. They are marked below.

Settings that are only safe on a test machine are refused, not warned about, when the relay
could be reached from outside. See [Test-only settings](#test-only-settings).

## Listener and TLS

The relay needs exactly one source for its certificate: ACME, or certificate files.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_LISTEN_ADDR` | `:443` | Address of the main listener, as `host:port`. The host may be empty for all interfaces. The port is a number from 0 to 65535, digits only. |
| `RELAY_PROXY_PROTOCOL_FROM` | none (off) | The addresses of a TLS router in front of the relay that sends a PROXY protocol v2 header, as a list of IP addresses or CIDRs. A connection from one of them must start with the header, or the relay closes it, and the relay counts its limits by the client address the header names. Connections from any other address are taken as they come. A prefix wider than `/8` for IPv4 or `/16` for IPv6, such as `0.0.0.0/0`, is refused: list routers, not networks, because anything at a trusted address can claim any client address. Link-local prefixes are refused too, since a link-local peer never matches them. See [Behind a TLS router on port 443](self-hosting.md#behind-a-tls-router-on-port-443). |
| `RELAY_PUBLIC_NAME` | none | The DNS name clients use for the relay, such as `relay.example.com`. No scheme, port or path, and not an IP address. One dot at the end is dropped. Required when `RELAY_AUTH` includes `privacypass`, because tokens are bound to this name, and when `RELAY_ACME` is on, because the certificate is issued for it. There is no default: set your own name. The relay looks the name up at start and every minute and refuses tunnels to the addresses it resolves to, as to its own; if the lookup fails, it warns once and keeps the last answer. |
| `RELAY_TLS_CERT_FILE` | none | Path of the certificate chain in PEM. Set it together with `RELAY_TLS_KEY_FILE`. The relay reads both files once, at startup: restart it after you renew them. |
| `RELAY_TLS_KEY_FILE` | none | Path of the private key in PEM. Set it together with `RELAY_TLS_CERT_FILE`. |
| `RELAY_ACME` | `false` | Get and renew a certificate for `RELAY_PUBLIC_NAME` with ACME. Cannot be combined with the certificate files. |
| `RELAY_ACME_EMAIL` | none | Optional contact address for the ACME account. A plain address, no display name. |
| `RELAY_ACME_CACHE_DIR` | `/var/lib/otus-relay/acme` | Where the ACME account key and the certificates are kept. Must be writable and should survive restarts. The relay makes it with mode `0700`; it warns if an existing directory is open to the group or others. |
| `RELAY_ACME_DIRECTORY_URL` | `https://acme-v02.api.letsencrypt.org/directory` | The ACME directory. The default is Let's Encrypt production. Must be an `https://` URL without a user name or password. |
| `RELAY_UNSAFE_PLAINTEXT` | `false` | Listen with plain HTTP, without TLS. For tests and local development only. Needs a loopback `RELAY_LISTEN_ADDR`. Cannot be combined with ACME, certificate files or `static`. Gives a warning. See [Test-only settings](#test-only-settings). |
| `RELAY_UNSAFE_PUBLIC_LISTENER` | `false` | Lets `RELAY_UNSAFE_PLAINTEXT` and `RELAY_AUTH=none` run on a listener that is not loopback. Only for a test network that cannot be reached from outside. Gives a warning. See [Test-only settings](#test-only-settings). |

## Authentication

[The protocol](protocol.md#authentication) describes the modes.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_AUTH` | `privacypass` | The modes clients may use: `privacypass`, `static`, `none`. A list, without duplicates. `none` must stand alone and needs a loopback `RELAY_LISTEN_ADDR`. `static` cannot be combined with `RELAY_UNSAFE_PLAINTEXT`. |
| `RELAY_STATIC_TOKENS` | none | The secrets for `static`, as a list. Each has 32 to 512 characters from letters, digits and `-._~+/`, and may end with `=`. |
| `RELAY_STATIC_TOKENS_FILE` | none | Path of a file with one secret per line, with the same rules. Blank lines and lines that start with `#` are skipped. At most 1 MiB. Secrets from the file and from `RELAY_STATIC_TOKENS` are used together. |
| `RELAY_ALLOW_UNAUTHENTICATED` | `false` | Must be `true` to use `none`. Without it the relay refuses to start with `none`. `none` makes the relay an open proxy, so it gives a warning. See [Test-only settings](#test-only-settings). |

With `static`, at least one secret is required. If secrets are set but `RELAY_AUTH` has no
`static`, they are ignored and the relay gives a warning.

## Privacy Pass

These apply when `RELAY_AUTH` includes `privacypass`.
[The protocol](protocol.md#privacy-pass) has the details.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_KEY_DIR` | `/var/lib/otus-relay/keys` | Where the issuer keys and the lists of spent tokens are kept. Must be writable and must survive restarts. Only one relay may use a directory. The relay also keeps the current [key mirror](self-hosting.md#the-key-mirror) document there, as `mirror.json`. `otus-relay keys mirror` reads this variable, `RELAY_KEY_ROTATION` and `RELAY_BATCH_MAX`, and no other. |
| `RELAY_KEY_ROTATION` | `720h` (30 days) | How long a key issues tokens. At least `72h`, because a new key is published 48 hours before it is used, and a whole number of seconds. |
| `RELAY_KEY_MIRROR` | none | The `https://` URL where you publish your key list a second time, without a user name or password. For information: the relay never fetches it. See [the key mirror](self-hosting.md#the-key-mirror). |
| `RELAY_SPENT_MAX` | `50000000` | The most spent tokens the relay records per key. At least 1. A key that reaches the limit cannot accept more tokens until it retires. |
| `RELAY_POW_BITS` | `22` | Proof-of-work difficulty for issuance, 0 to 32. `0` turns proof of work off. |
| `RELAY_ISSUANCE_PER_DAY` | `5000` | Tokens one client may get per rolling 24 hours, at most 1073741824 (2³⁰). `0` means no limit, for private relays. |
| `RELAY_BATCH_MAX` | `100` | The most tokens in one batch request, 1 to 253. 253 is the most that fits the issuer's request size limit. |
| `RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE` | `false` | Start although a key's list of spent tokens is missing, with an empty list. Tokens already spent under that key then work once more. Gives a warning. See [Recovering the issuer](#recovering-the-issuer). |
| `RELAY_UNSAFE_KEY_RESET` | `false` | Start over when no key fits the current time: delete the old keys and make a new one. Every token the apps hold stops working. Gives a warning. See [Recovering the issuer](#recovering-the-issuer). |

With `RELAY_POW_BITS=0` and `RELAY_ISSUANCE_PER_DAY=0` together, tokens are free and without
limit: anyone who can reach the relay can use it as much as they like. The relay gives a warning.
Keep at least one of the two unless only people you trust can reach the relay.

### Recovering the issuer

The relay refuses to start, rather than lose state without a word, in two cases. Set the matching
variable for one start, then remove it again:

- **A key file without its list of spent tokens.** The list sits next to the key in
  `RELAY_KEY_DIR`. If it was lost, for example in a partial restore from a backup, the relay
  cannot tell which tokens were spent. You can delete the key file instead: its tokens stop
  working and the apps fetch new ones. Or set `RELAY_UNSAFE_ALLOW_MISSING_SPENT_STORE=true`:
  the relay starts with an empty list, and tokens already spent under that key are accepted
  once more.
- **No key fits the current time.** Every key has retired, because the relay was down longer
  than about two rotation periods or the clock jumped forward, or every key starts
  more than a rotation period ahead, because the clock jumped back. First check the clock: a
  wrong clock is the usual cause, and fixing it is the whole fix. If the clock is right, set
  `RELAY_UNSAFE_KEY_RESET=true`. The relay deletes the retired keys, makes a new one that issues
  at once, and the apps fetch new tokens. If you run a key mirror, publish the new key list right
  away.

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

Every duration must be at least `1ms`. `500us` is refused.

The relay also caps connections in any state, such as TLS handshakes and issuance requests: four
per tunnel slot, so `4 × RELAY_MAX_TUNNELS` in all and `4 × RELAY_MAX_TUNNELS_PER_CLIENT` per
client. Each open tunnel uses two file descriptors, one to the client and one to the image host,
and every other connection one. With the defaults that is up to about 20,500, so raise the open
file limit to at least 32768. The systemd unit and the compose file set 65536.

## Destination rules

The relay refuses tunnels to private, local and cloud metadata addresses on its own.
[The protocol](protocol.md#destination-rules-ssrf) lists them. These variables add to that.

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_SELF_ADDRS` | none | The relay's own public addresses, as a list of IP addresses or CIDRs. Tunnels to them are refused, so a tunnel cannot reach the relay or services next to it. The relay already refuses the addresses on its network interfaces and those `RELAY_PUBLIC_NAME` resolves to. Set this when the public address is neither: in a container or behind NAT where the name points elsewhere, such as at a load balancer, or for services next to the relay. |
| `RELAY_DENY_CIDRS` | none | More addresses to refuse, as a list of CIDRs or IP addresses. |
| `RELAY_ALLOW_CIDRS` | none | Addresses to let through although the built-in rules refuse them, as a list of CIDRs or IP addresses. For tests only: every entry must lie inside `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`. Anything else, such as `0.0.0.0/0`, is an error. It never opens link-local or cloud metadata addresses. Gives a warning. |

A CIDR with host bits set, such as `198.51.100.77/24`, is read as its network, `198.51.100.0/24`.

**NAT64.** If the relay's network reaches IPv4 hosts through NAT64 with its own prefix, add that
prefix to `RELAY_DENY_CIDRS`. The relay knows the well-known prefix `64:ff9b::/96` and checks the
IPv4 address inside it. It cannot detect a network-specific prefix: an address such as
`2001:db8:64::a00:1` looks like any public IPv6 address, and the NAT64 gateway would deliver it
to `10.0.0.1`. With the prefix denied, the relay reaches IPv4 hosts over IPv4, or not at all on
an IPv6-only network.

## Metrics

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_METRICS_ADDR` | none (off) | Address of the metrics listener, as `host:port`, such as `127.0.0.1:9090`. The port is a number from 1 to 65535 and must differ from the port of `RELAY_LISTEN_ADDR`. Must be a loopback address (`127.0.0.1`, `[::1]` or `localhost`) unless `RELAY_METRICS_ALLOW_PUBLIC` is on. |
| `RELAY_METRICS_ALLOW_PUBLIC` | `false` | Allow a metrics address that is not loopback, such as `:9090` in a container. Firewall the port yourself. Gives a warning. |

## Logging and shutdown

| Variable | Default | Meaning and rules |
|---|---|---|
| `RELAY_LOG` | `off` | How much the relay logs: `off`, `error`, `info` or `debug`. At every level it logs errors and startup events at most, never client addresses, destination hosts, tokens or per-tunnel records. |
| `RELAY_LOG_FORMAT` | `text` | `text` or `json`. |
| `RELAY_SHUTDOWN_TIMEOUT` | `30s` | How long open tunnels may finish after the relay is told to stop. At least `1ms`. |

## Test-only settings

Three settings exist for tests and local development. On a relay that others can reach, each
one gives away what the relay is there to protect, so a warning is not enough. The relay refuses
to start instead:

- **`RELAY_UNSAFE_PLAINTEXT=true`** and **`RELAY_AUTH=none`** need a loopback
  `RELAY_LISTEN_ADDR`: the host must be a loopback address such as `127.0.0.1` or `[::1]`, or
  `localhost`. An empty host, as in the default `:443`, means all interfaces and is not loopback.
- **`RELAY_UNSAFE_PLAINTEXT=true` with `static`** is always refused. The secrets would cross
  the network in the clear. Test static tokens with certificate files, or test plain HTTP with
  `none`.
- **`RELAY_ALLOW_CIDRS`** takes loopback and private ranges only, as listed under
  [Destination rules](#destination-rules).

`RELAY_UNSAFE_PUBLIC_LISTENER=true` lifts the first rule, and only that one. It is for a test
network where the listener has to be reachable and nothing outside can reach it: containers on
an internal Docker network, or a CI job. Plain HTTP shows tokens and destination names to that
network, and `none` lets everyone on it use the relay. Never set it on a server with a public
address.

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
