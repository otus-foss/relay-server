# Relay protocol, version 1

This is the contract between the Otus apps and a relay. The server in this repository and the
client in [otus-foss/mail](https://github.com/otus-foss/mail) both follow it. Change it only in a
pull request that updates both sides, or keeps old clients working.

Background and requirements: [mail #152](https://github.com/otus-foss/mail/issues/152).

## What the relay is

A blind HTTPS CONNECT relay. The app opens TLS to the relay, asks for a tunnel to an image host,
and then runs its own TLS session with the image host inside the tunnel. The relay copies bytes.
It never terminates the inner TLS, so it never sees URLs, headers, cookies or images.

The relay sees: the client IP, the destination host name and port, timing, and byte counts.

## Transport

- The relay listens for TLS 1.3 (TLS 1.2 allowed only with AEAD suites). ALPN `http/1.1` only;
  HTTP/2 is never negotiated.
- TLS session resumption is off on both sides (no session tickets, no session cache), so a resumed
  session cannot link token issuance to later tunnels. Clients use separate connections for
  issuance and for tunnels.
- One CONNECT per outer TLS connection. After `200`, the connection is the tunnel until either
  side closes it. A second request on the same connection is never parsed.
- Plain-HTTP listeners exist only for tests and local development, behind an explicit flag.

## Opening a tunnel

```
CONNECT img.example.com:443 HTTP/1.1
Host: img.example.com:443
Proxy-Authorization: PrivateToken token="<base64url Token>"
```

- The target must be a DNS name or IP literal with port `443`. Any other port: `403`.
- `Host` must equal the CONNECT target. No other headers are required. The relay ignores unknown
  headers and never forwards any header.
- The request head is at most 8 KiB and must arrive within 10 seconds of the TLS handshake.
- The relay checks `Proxy-Authorization` before any DNS lookup or dial.
- After `200`, the first bytes from the client must be a TLS handshake record (`0x16 0x03`).
  Anything else closes the tunnel. This keeps SSH, VPNs and plain HTTP out of the relay.

Responses (status line, `Content-Length: 0`, nothing else unless listed):

| Status | When |
|---|---|
| `200 Connection established` | Token valid, target allowed, upstream TCP connected. Tunnel starts. |
| `400 Bad Request` | Malformed request, `Host` mismatch, not CONNECT. |
| `403 Forbidden` | Port not 443, or the resolved address is not public (see below). |
| `407 Proxy Authentication Required` | Missing, malformed, unknown-key, or already spent token. Carries `Proxy-Authenticate` (below). |
| `429 Too Many Requests` | Per-IP concurrency or rate limit. `Retry-After` in seconds. |
| `502 Bad Gateway` | DNS failure, upstream refused or unreachable. |
| `504 Gateway Timeout` | Upstream connect took longer than 10 seconds. |
| `503 Service Unavailable` | The relay is shedding load. |

Error responses close the connection.

## Destination rules (SSRF)

The relay resolves the name itself and checks the address inside the dialer's `Control` hook, right
before `connect(2)`, so DNS rebinding cannot swap it after the check. It requires a global unicast
address (after unmapping IPv4-mapped IPv6) and refuses, with `403`:

- loopback, private (RFC 1918), CGNAT `100.64.0.0/10`, link-local, multicast, broadcast,
  unspecified, documentation and benchmarking ranges, `0.0.0.0/8`, `240.0.0.0/4`;
- IPv6 loopback, ULA `fc00::/7`, link-local `fe80::/10`, multicast, documentation, discard;
- IPv4-mapped, IPv4-compatible, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16` and
  Teredo `2001::/32` addresses whose embedded IPv4 address is refused;
- cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, and the like) even if an operator
  widens the rules;
- the relay host's own interface addresses and its configured public addresses
  (`RELAY_SELF_ADDRS`), so a tunnel cannot reach the relay or services next to it;
- any extra CIDRs in the operator's deny list (`RELAY_DENY_CIDRS`).

Operators may add an allow list of CIDRs for testing only.

## Tunnel limits

Defaults, all configurable:

| Limit | Default |
|---|---|
| Bytes per tunnel, both directions together | 16 MiB |
| Tunnel lifetime | 60 s |
| Idle time with no bytes either way | 15 s |
| Concurrent tunnels per client IP (IPv4 address or IPv6 /56) | 16 |
| Concurrent DNS lookups and dials total | 256 |
| Concurrent tunnels total | 4096 |

When a limit is hit the relay closes both sides. The app treats it as a failed fetch.

## Authentication

A relay runs one or more of these modes (`RELAY_AUTH`, comma separated):

- `privacypass`: Privacy Pass tokens, below. The default Otus instance uses only this.
- `static`: `Proxy-Authorization: Bearer <secret>`, checked in constant time against a list of
  secrets the operator sets. For self-hosters who hand one secret to their own users.
- `none`: no authentication. Allowed only together with an explicit
  `RELAY_ALLOW_UNAUTHENTICATED=true`, for local tests.

### Privacy Pass

Token type `0x0002`, publicly verifiable, blind RSA 2048 with SHA-384 and PSS
([RFC 9578 section 6](https://www.rfc-editor.org/rfc/rfc9578#section-6),
[RFC 9474](https://www.rfc-editor.org/rfc/rfc9474) `RSABSSA-SHA384-PSS-Deterministic`). The relay
is both the issuer and the origin.

**Challenge.** Tokens are fetched in advance, so the challenge is fixed per relay and key:

- `issuer_name` = the relay's public host name (`RELAY_PUBLIC_NAME`), e.g. `relay.otusfoss.com` (the default Otus relay);
- `redemption_context` = empty;
- `origin_info` = the same host name.

A `407` carries

```
Proxy-Authenticate: PrivateToken challenge="<base64url TokenChallenge>", token-key="<base64url key>"
```

with one header per current key, per [RFC 9577](https://www.rfc-editor.org/rfc/rfc9577).

Base64url values in these headers follow RFC 9577 and carry padding when their length needs it.
Tokens (354 bytes) and keys (342 bytes) never need it; the TokenChallenge usually does (for
`relay.otusfoss.com` it ends in `==`). Clients decode with or without padding.

**Token.** `token_type (2) || nonce (32) || challenge_digest (32) || token_key_id (32) ||
authenticator (256)`, base64url in the header (354 bytes, so never padded). The relay checks the type, that
`challenge_digest` is SHA-256 of the fixed challenge, that `token_key_id` names a current key, the
RSA-PSS signature, and that the nonce was never spent under that key. One token opens one tunnel.

**Double spending.** The relay records spent nonces per key until that key retires. Single-node
relays keep them in a local store that survives restarts. A token is spent when the
relay accepts it, right before the dial, and is never refunded: a later `403`, `502` or `504` from
the dial still spends it. Port and concurrency checks run before the token is looked at.

**Issuer directory.** `GET /.well-known/private-token-issuer-directory`, as in
[RFC 9578 section 4](https://www.rfc-editor.org/rfc/rfc9578#section-4):

```json
{
  "issuer-request-uri": "/token-request",
  "token-keys": [
    { "token-type": 2, "token-key": "<base64url SPKI, RSASSA-PSS OID>", "not-before": 1764547200 }
  ],
  "otus-batch-request-uri": "/v1/token-batch",
  "otus-batch-max": 100
}
```

Served over the same TLS listener. These plain HTTP requests are allowed on a connection only when
it is not a CONNECT. `Cache-Control: max-age=3600`.

**Issuance, one token.** `POST /token-request` with `Content-Type: application/private-token-request`
and a `TokenRequest` body (`token_type (2) || truncated_token_key_id (1) || blinded_msg (256)`).
Response `200`, `Content-Type: application/private-token-response`, body `blind_sig (256)`.

**Issuance, batch (Otus extension).** `POST /v1/token-batch` with
`Content-Type: application/x-otus-private-token-batch-request` and body
`count (2, big endian) || count × TokenRequest`, `1 ≤ count ≤ otus-batch-max`. Response `200`,
`Content-Type: application/x-otus-private-token-batch-response`, body `count × blind_sig (256)` in
request order. All requests in a batch must name the same key.

**Proof of work.** Every issuance request carries a solved puzzle, so tokens cost the client some
CPU time instead of an identity. `GET /v1/pow-challenge` returns

```json
{ "challenge": "<base64url 32 random bytes || 8-byte expiry || HMAC>", "bits": 22 }
```

The client finds an 8-byte `solution` such that `SHA-256(challenge || solution)` starts with `bits`
zero bits, and sends `Otus-PoW: <challenge>.<base64url solution>` with the issuance request. The
hash covers the decoded bytes (72 challenge bytes, then 8 solution bytes), not the base64 text.
Bits count from the most significant bit of the first hash byte. Both values are base64url without
padding (96 and 11 characters); the client sends the challenge exactly as it received it. The
relay checks the HMAC, the expiry (5 minutes), the work, and that the challenge was not used before.
One solved challenge covers one batch. `RELAY_POW_BITS`, default `22` (a second or two on a phone);
`0` turns proof of work off; then the header is not required and the challenge endpoint answers
`"bits": 0`. Missing or bad work: `403`.

**Issuance errors.** `400` for a malformed batch (bad count or length), `403` for missing or bad
proof of work, `405` for a wrong method, `413` for a body over the batch limit, `415` for a wrong
`Content-Type`, `422` for a wrong token type, an unknown `truncated_token_key_id`, a wrong
`blinded_msg` size or a batch naming several keys (as in RFC 9578), `429` over the issuance limit,
and `503` when the relay cannot issue right now. `429` and `503` carry `Retry-After`.

**Issuance limits.** Counted in tokens per client IP (IPv4 address or IPv6 /56) per rolling 24
hours. `RELAY_ISSUANCE_PER_DAY`, default `5000`; `0` disables the limit (for private relays).
Over the limit: `429` with `Retry-After`. The relay never learns anything else about the client at
issuance.

**Keys.** The relay keeps its issuer keys in a directory (`RELAY_KEY_DIR`) and rotates them on a
schedule (`RELAY_KEY_ROTATION`, default 30 days). A new key is published 2 days before it becomes
the issuing key. An old key keeps verifying for one rotation period after it stops issuing, then
retires with its spent-nonce store. At most 3 keys are published at once.

**Key consistency.** A relay could hand each user their own key and recognise them by it. Two
defences:

- The app refuses a directory with more than 3 keys and remembers the keys it has seen.
- An operator may publish its key list at a second, independent URL (`RELAY_KEY_MIRROR`, for the
  Otus instance a file in a public GitHub repository). The app fetches that mirror **through a
  tunnel of the same relay**, so the fetch hides the client IP and the relay cannot change it
  (end-to-end TLS). If the directory names a key the mirror does not, the app stops using the relay
  and says so. For a self-hosted relay without a mirror, this check is skipped.
  - The mirror is the same JSON as the issuer directory (`otus-relay keys mirror` prints it).
    The app reads only `token-keys` from it. The mirror may list a key before the directory
    does: the relay makes the next key a full rotation period before it issues, and puts it in
    the directory only 2 days ahead.
  - The app refuses a mirror listing more than 3 keys.
  - With a mirror, the app takes the issuing key from the mirror, not from the directory: the
    entry with the newest `not-before` that has passed. The directory must list that key with the
    same `not-before`, or the app stops using the relay and says so. Around a rotation the clocks
    may disagree for a moment; if issuance answers `422` for that key, the app retries later.
  - A key counts as confirmed for 24 hours after a mirror fetch that listed it. While the mirror
    cannot be fetched, the app uses only keys confirmed in the last 24 hours, and after that stops
    using the relay until a fetch succeeds. A key missing from a successful fetch is dropped.
    Before the first successful fetch, the app does not use the relay.

## Other endpoints

- `GET /healthz`: `200 ok` when the relay accepts tunnels. Used by the app's *Test connection*.
- Metrics, if enabled, on a separate listener bound to localhost by default
  (`RELAY_METRICS_ADDR`). Counters only: tunnels opened, refused by reason, bytes, tokens issued
  and redeemed. Never IPs, host names, or tokens.

## Logging

Off by default. With logging on, the relay may log errors and startup events, never client IPs,
destination hosts, tokens, or per-tunnel records.

## Client rules (app side)

- Turn off TLS session resumption, and keep issuance and tunnel connections apart.
- Keep a pool of finalized tokens per relay and key; refill below 20 by fetching a batch at a
  random time, not right before a sync, so issuance and redemption timing don't line up.
- Drop tokens whose key retired. Refuse a directory with more than 3 keys.
- One token per tunnel. Do not reuse a tunnel for a different account.
- On `407` with a spent or unknown token, drop that token and retry once with another.
- On any failure, the image keeps its placeholder. Never fall back to a direct fetch.
