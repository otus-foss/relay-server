# Self-hosting

This guide sets up your own relay for Otus Mail: one container, or one binary under systemd.
[Configuration](configuration.md) lists every setting. Read the
[threat model](threat-model.md) first: whoever runs a relay sees the IP addresses of its users
and the image hosts they contact. If you run one for other people, they have to trust you with
that.

## What you need

- A server with a public IP address. amd64 or arm64, Linux.
- A DNS name that points at it, such as `relay.example.com`.
- TCP port 443 open from the internet.
- Outgoing TCP port 443 to anywhere, and DNS.
- Docker with Compose, or systemd.

Expose the relay directly, or through a TLS router that forwards its connections without
decrypting them, as in [Behind a TLS router on port 443](#behind-a-tls-router-on-port-443). Do
not put an HTTP reverse proxy, a CDN or a TLS-terminating load balancer in front of it. The app
expects the relay itself to answer TLS and `CONNECT`, and the relay counts its limits per client
address, so it has to see the real one.

## Quick start with Docker Compose

This runs a relay with a Let's Encrypt certificate and one shared secret.

1. Create an `A` record for your name, and an `AAAA` record if the server has IPv6.
2. Copy [`docker-compose.yml`](../docker-compose.yml) to the server and replace
   `relay.example.com` with your name.
3. Make a secret, in a file named `.env` next to it that only you can read:

   ```sh
   touch .env && chmod 600 .env
   echo "RELAY_STATIC_TOKENS=$(openssl rand -hex 32)" >> .env
   ```

4. Add the server's public addresses to `.env`, IPv4 and IPv6, separated by commas. These are
   the addresses your DNS name points at:

   ```sh
   echo "RELAY_SELF_ADDRS=203.0.113.7,2001:db8::7" >> .env
   ```

   Inside a container the relay cannot see the server's addresses. Without this setting a
   tunnel could reach the relay itself, or another service on the server, through the public
   address. Compose refuses to start until it is set.

5. Start it:

   ```sh
   docker compose up -d
   ```

6. [Check that it works](#check-that-it-works).

The compose file runs the container with a read-only root file system, no Linux capabilities
and no way to gain privileges. Certificates and keys live in the `relay-data` volume, so they
survive upgrades.

Things to know about Docker:

- **Port 443 without root.** The relay runs as user 65532 and still binds port 443. Docker
  allows that inside a container: it sets `net.ipv4.ip_unprivileged_port_start=0` there. If your
  runtime does not, set `RELAY_LISTEN_ADDR=:8443` and publish `443:8443`.
- **Your own addresses.** Step 4 is not optional. Outside a container the relay reads the
  addresses of the server's network interfaces at start and refuses tunnels to them. Inside a
  container it sees only the container's own address, so you have to name the public ones in
  `RELAY_SELF_ADDRS`. Update the setting when the server's addresses change.
- **Client addresses.** The relay counts its limits per client address. With the default bridge
  network Docker passes the real address through. Some setups, such as rootless Docker or IPv6
  through Docker's userland proxy, show every client as one internal address. Then all clients
  share one limit.
- **Image tags.** `latest` is the release with the highest version, and `1.2` is the newest
  `1.2.x`. A fix for an older release line does not move either back. `1.2.3` names one
  release. `main` is the newest commit, and `sha-<commit>` names one commit of `main`. A tag
  only ever names an image that passed the vulnerability scan for both platforms and is
  signed. For a server you care about, [verify the image](#verify-what-you-run) and pin it by
  digest.
- **Open files.** Each tunnel holds two sockets. The compose file raises the limit to 65536,
  enough for the default `RELAY_MAX_TUNNELS`. Raise both together.
- **Building it yourself.** `docker build -t relay-server .` needs BuildKit, which Docker 23 and
  later use by default.

## Binary and systemd

Each [release](https://github.com/otus-foss/relay-server/releases) has an archive per platform,
such as `otus-relay_1.2.3_linux_amd64.tar.gz`. It holds the `otus-relay` binary, the
`relay-client` test client, these docs, and the systemd files in `deploy/`.
[Verify the download](#verify-what-you-run), then:

```sh
mkdir otus-relay && tar -xzf otus-relay_1.2.3_linux_amd64.tar.gz -C otus-relay && cd otus-relay
sudo install -m 0755 otus-relay /usr/local/bin/otus-relay
sudo install -D -m 0644 deploy/otus-relay.sysusers /etc/sysusers.d/otus-relay.conf
sudo systemd-sysusers /etc/sysusers.d/otus-relay.conf
sudo install -D -m 0600 deploy/env.example /etc/otus-relay/env
sudo install -m 0644 deploy/otus-relay.service /etc/systemd/system/otus-relay.service
```

The second and third lines make the system user `otus-relay`, which the service runs as.

Edit `/etc/otus-relay/env`: set `RELAY_PUBLIC_NAME` and put a secret in `RELAY_STATIC_TOKENS`
(`openssl rand -hex 32` makes one). Then start the relay:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now otus-relay
systemctl status otus-relay
```

If a setting is wrong, the relay does not start. `journalctl -u otus-relay` shows which variable
to fix. The relay prints these messages, and its warnings about risky settings, also when
logging is off.

[The unit](../deploy/otus-relay.service) runs the relay as its own system user, `otus-relay`,
which has no home, no shell and no password, with one privilege: binding port 443. The file
system is read-only for it except `/var/lib/otus-relay`, where systemd keeps its certificates
and keys. Core dumps are off, because one would hold keys and tokens. The env file stays at
mode `0600` and owned by root: systemd reads it, the relay's user cannot.

The relay reads the addresses of the server's network interfaces when it starts and refuses
tunnels to them. If the public address is not on an interface, as behind NAT or with a floating
address, set `RELAY_SELF_ADDRS` in the env file.

To build from source instead, install Go and run `make build`. The binary is `bin/otus-relay`.

## TLS

The relay answers TLS itself and needs a certificate for `RELAY_PUBLIC_NAME`. Pick one source.

**ACME (recommended).** Set `RELAY_ACME=true`. The relay gets a certificate from Let's Encrypt
and renews it on its own. The certificate authority checks the name by connecting to port 443
(the TLS-ALPN-01 challenge), so:

- the DNS name must already point at the server;
- port 443 must be reachable from the internet, on the address the name points at.

Keep `RELAY_ACME_CACHE_DIR` on a disk that survives restarts. Without it the relay asks for a
new certificate on every start and runs into Let's Encrypt's rate limits. While you test, use
the staging directory, which has higher limits and issues untrusted certificates:
`RELAY_ACME_DIRECTORY_URL=https://acme-staging-v02.api.letsencrypt.org/directory`.

**Certificate files.** Set `RELAY_TLS_CERT_FILE` and `RELAY_TLS_KEY_FILE` to PEM files. The
relay's user must be able to read them:

- Docker: mount them read-only, for example `- ./tls:/tls:ro`, readable by user 65532.
- systemd: use the `LoadCredential=` lines in the unit. They are commented out, with the paths
  to put in the env file.

The relay reads the files once, at startup. Restart it after you renew them, for example from
a certbot deploy hook: `systemctl restart otus-relay` or `docker compose restart relay`.

## Behind a TLS router on port 443

If another server already owns port 443, such as Caddy for your websites, it can hand the
relay's connections over by name. This is the only kind of proxy that works in front of the
relay. The router reads the server name from the start of the TLS handshake and forwards the
connection with its bytes unchanged. It must not terminate TLS: the relay answers TLS itself.

The router also has to tell the relay who the client is. Otherwise every connection comes from
the router's address, and all clients share one limit. The router does this with a PROXY
protocol v2 header at the start of each connection, and the relay reads it from the addresses in
`RELAY_PROXY_PROTOCOL_FROM`.

With Caddy you need the [layer4 app](https://github.com/mholt/caddy-l4), built in with
`xcaddy build --with github.com/mholt/caddy-l4`. Use it as a listener wrapper, so Caddy keeps
serving your websites on the same port. Connections for the relay's name go to the relay, and
all others go on to Caddy's own `tls`:

```
{
	servers :443 {
		listener_wrappers {
			layer4 {
				@relay tls sni relay.example.com
				route @relay {
					proxy {
						proxy_protocol v2
						upstream 127.0.0.1:8443
					}
				}
			}
			tls
		}
	}
}
```

Then let the relay listen where the router connects, and trust the router's address:

- **systemd.** Set `RELAY_LISTEN_ADDR=127.0.0.1:8443` and `RELAY_PROXY_PROTOCOL_FROM=127.0.0.1`.
- **Docker.** Publish the port on loopback only, `127.0.0.1:8443:443` instead of `443:443`.
  The relay does not see the connection come from `127.0.0.1`. Docker forwards it from the
  gateway of the container's network, so trust that address. Find it with
  `docker network inspect <project>_default --format '{{(index .IPAM.Config 0).Gateway}}'`,
  where `<project>` is the name of the folder that holds the compose file, then set
  `RELAY_PROXY_PROTOCOL_FROM` to it, such as `172.18.0.1`. The gateway can change when the
  network is made again. To keep it, give the network a fixed subnet and gateway in the compose
  file. Trust the gateway's single address, never the subnet, and keep the relay alone on that
  network: a container beside it could take over the gateway's address and send headers of its
  own.

Trust the router and nothing else. Whatever connects from a trusted address can name any
client address in its header, to escape its limits or to use up someone else's. Keep the
relay's port closed to everything but the router, as the loopback addresses above do. The
relay refuses a prefix wider than `/8` for IPv4 or `/16` for IPv6, and link-local addresses.

If the router stops sending headers, or its address no longer matches, the relay closes every
connection. With [metrics](#metrics) on, `relay_proxy_header_failures_total` counts them.

Everything else stays as it is. ACME works: the router forwards the certificate authority's
check like any other connection to the name. `RELAY_SELF_ADDRS` still names the server's public
addresses. `otus-relay healthcheck` sends a header of its own when the relay would expect one
from the address it connects from.

The router sees each client's address and when it connects, as the relay does. Make sure it
does not log the connections it forwards, for the same reason as the firewall logs below.

## DNS and firewall

| Direction | What | Why |
|---|---|---|
| In | TCP 443 from anywhere | The app, and the ACME check. |
| Out | TCP 443 to anywhere | Tunnels to image hosts, and ACME. |
| Out | DNS, to your resolver | The relay resolves image host names itself. |

Nothing else is needed. The relay only opens tunnels to port 443 and refuses private, local
and cloud metadata addresses on its own. A firewall that also blocks outgoing traffic to your
private networks is a good second line. The systemd unit has an `IPAddressDeny=` line for
this, commented out.

**NAT64.** On a network that reaches IPv4 hosts through NAT64 with its own prefix, add that
prefix to `RELAY_DENY_CIDRS`. The relay checks the IPv4 address inside the well-known prefix
`64:ff9b::/96`, but it cannot detect a network-specific prefix: such an address looks like any
public IPv6 address, and the gateway would deliver it to the private IPv4 address inside it.
Ask your provider if you are not sure. Most servers with a public IPv4 address do not use
NAT64.

Do not turn on connection logging in the firewall, flow logs at the cloud provider, or packet
captures on this server. They would record exactly what the relay is built not to record:
which address contacted which image host, and when.

## Authentication

A relay without authentication is an open proxy. Pick how clients prove they may use it.

**Static tokens** (`RELAY_AUTH=static`) are shared secrets. Give the same secret to everyone, or
one per person with a list in `RELAY_STATIC_TOKENS` or a file in `RELAY_STATIC_TOKENS_FILE`.
Separate secrets let you remove one person. They also let you tell your users apart, so a single
shared secret is the more private choice among people who trust each other. To replace a secret,
add the new one, hand it out, remove the old one, and restart.

**Privacy Pass** (`RELAY_AUTH=privacypass`, the default) gives clients anonymous single-use
tokens. The relay cannot link a tunnel to the request that fetched its token. It suits a relay
that is open to people you do not know. The next section covers it.

## Privacy Pass

Set `RELAY_AUTH=privacypass` and `RELAY_PUBLIC_NAME`. Tokens are bound to the name, so changing
it later makes every token the apps still hold useless.

The relay makes and rotates its own keys in `RELAY_KEY_DIR`. With the default
`RELAY_KEY_ROTATION` of 30 days:

- A key issues tokens for 30 days.
- It keeps accepting its tokens for 30 more days, then retires. Its list of spent tokens is
  deleted with it.
- The next key is made a full period before it starts issuing, and appears in the relay's key
  directory 2 days before.
- The directory never lists more than 3 keys.

Every spent token is recorded until its key retires, so a token works once. Each record takes
little space, but a busy relay records many. `RELAY_SPENT_MAX` caps the number per key.

Two settings limit abuse of issuance. `RELAY_POW_BITS` makes each batch of tokens cost the
client a second or two of CPU time. `RELAY_ISSUANCE_PER_DAY` caps the tokens per client address
per day. On a private relay you may relax them. With both at `0`, tokens are free and without
limit for everyone who can reach the relay, and the relay warns about it at start.

Run one relay per key directory and per name. Two relays that share a name but not the list of
spent tokens would each accept the same token once.

### The key mirror

A relay could give each user a different key and recognise them by it. The app refuses a key
directory with more than 3 keys, but that alone does not rule the attack out: a relay could
serve each user a different small directory.

A key mirror does more. You publish your key list a second time, at a place you do not serve
from the relay. That makes the list public and auditable: anyone can compare it with what your
relay serves them. The app does this on every user's behalf:

- It fetches the mirror through a tunnel of your relay, so the fetch hides the user and the
  relay cannot change the answer.
- If the relay's directory names a key that the mirror does not, the app stops using the relay
  and says so.
- The app takes the key it gets tokens for from the mirror, not from the relay's directory, and
  the directory must list that same key.
- The app refuses a mirror listing more than 3 keys.
- A key counts as confirmed for 24 hours after a fetch of the mirror that listed it. While the
  mirror cannot be fetched, the app keeps using keys confirmed in the last 24 hours, then stops
  using the relay until a fetch succeeds. Before its first successful fetch, the app does not use
  the relay at all.

You write the mirror yourself, so it is a public statement, not a proof. What holds you to it
is that everyone gets the same list, that the list is short, and that its history shows every
change. The [threat model](threat-model.md#key-consistency) says what remains.

A mirror is optional. Without one the app skips this check. A public repository on GitHub works
well: the file has a stable `https://` address and a public history.

1. Start the relay once, so it makes its keys. The relay keeps the current key list in
   `RELAY_KEY_DIR` as `mirror.json` (`/var/lib/otus-relay/keys/mirror.json` by default), and
   rewrites that file, in one step, whenever the list changes. At log level `info` it logs each
   change.
2. Print the key list:

   ```sh
   # Docker. -T keeps terminal control characters out of the file.
   docker compose exec -T relay otus-relay keys mirror > relay.example.com.json

   # systemd, as the relay's user:
   sudo -u otus-relay /usr/local/bin/otus-relay keys mirror > relay.example.com.json
   ```

   The command prints the relay's `mirror.json`, which the relay made with its own settings. A
   key dir without that file comes from a relay older than this command; then the command
   computes the list from the keys there with `RELAY_KEY_ROTATION` and `RELAY_BATCH_MAX`. Standard
   error says which of the two it printed, and for a computed list, which rotation it used. The
   command reads `RELAY_KEY_DIR`, `RELAY_KEY_ROTATION` and `RELAY_BATCH_MAX` and no other
   setting, so it needs neither the env file nor a token. It only reads, and the running relay is
   not disturbed. If you set `RELAY_KEY_DIR` in the env file, pass the same value along; for a
   computed list, pass the other two as well:
   `sudo -u otus-relay env RELAY_KEY_DIR=/your/keys RELAY_KEY_ROTATION=1440h /usr/local/bin/otus-relay keys mirror`.
   Do not run it as root or as another user: the state directory is closed to everyone but
   `otus-relay`, and should stay so.

3. Publish the file at the mirror address before apps learn about it, and set
   `RELAY_KEY_MIRROR` to that address. The relay never fetches it. The setting records where the
   list is. An app that knows of a mirror does not use the relay until it has fetched it once.
4. Do this again once per rotation period. The list changes when the relay makes its next key,
   which is a full period before that key issues. The key appears in the relay's directory 2
   days before it issues. The mirror must have it by then. With the defaults you have 28 days.

Put a reminder in your calendar, or have a timer publish `mirror.json` whenever it changes.
If the mirror falls behind, apps stop using your relay until you update it. If the mirror
cannot be reached, apps keep using the keys they confirmed in the last 24 hours, and after that
stop using the relay until the mirror can be fetched again. Keep the mirror's host reliable.

### What to back up

Nothing. The state directory (`/var/lib/otus-relay`, or the `relay-data` volume) holds only
things the relay can make again, and restoring an old copy does harm. Keep it on a disk that
survives restarts and leave it out of backups.

What a loss means:

- **Issuer keys lost.** The relay makes new keys at the next start. Every token the apps still
  hold becomes invalid; the apps drop them and fetch new ones. If you run a key mirror, publish
  the new list at once: until then the apps see a key the mirror does not know and stop using
  the relay.
- **Spent-token lists lost, keys kept.** Tokens that were already used work a second time,
  until their key retires. This is why restoring keys from a backup is a bad idea: the backup's
  list of spent tokens is out of date.
- **ACME cache lost.** The relay gets a new certificate at the next start.

If you move the relay to another server, stop it, move the whole directory, and start it
there.

## Metrics

Metrics are off by default. Set `RELAY_METRICS_ADDR=127.0.0.1:9090` and scrape that address with
Prometheus. The relay exports counters only: tunnels opened, tunnels refused by reason, bytes,
tokens issued and redeemed. Never addresses, host names or tokens.

In Docker, a loopback address inside the container cannot be reached from outside it. Listen on
all interfaces of the container and publish the port on the host's loopback only:

```yaml
    environment:
      RELAY_METRICS_ADDR: ":9090"
      RELAY_METRICS_ALLOW_PUBLIC: "true"
    ports:
      - "443:443"
      - "127.0.0.1:9090:9090"
```

Counters with a timestamp are still data about your users. On a relay with few users, a graph of
tunnels per minute shows when each of them gets mail. Keep the metrics private and do not keep
them longer than you need.

## Logging

The relay logs nothing by default. Set `RELAY_LOG=error` to see problems, and read them with
`journalctl -u otus-relay` or `docker compose logs relay`. At every level the relay keeps client
addresses, destination hosts, tokens and per-tunnel records out of its logs.

## Commands

`otus-relay` with no arguments runs the relay. `healthcheck` reads only `RELAY_LISTEN_ADDR`,
`RELAY_PROXY_PROTOCOL_FROM`, `RELAY_PUBLIC_NAME` and `RELAY_UNSAFE_PLAINTEXT`; run it with the relay's environment
(`docker compose exec relay ...`, or `systemd-run` as in
[Check that it works](#check-that-it-works)) so they match. `keys mirror` reads only
`RELAY_KEY_DIR`, `RELAY_KEY_ROTATION` and `RELAY_BATCH_MAX`, as
[the key mirror](#the-key-mirror) section shows.

| Command | What it does |
|---|---|
| `otus-relay` or `otus-relay serve` | Runs the relay until it gets `SIGINT` or `SIGTERM`, then gives open tunnels `RELAY_SHUTDOWN_TIMEOUT` to finish. A second signal stops it at once. |
| `otus-relay healthcheck` | Exits 0 when the local relay answers `/healthz` with `200`, else 1. See [Check that it works](#check-that-it-works). |
| `otus-relay keys mirror` | Prints the [key mirror](#the-key-mirror) document: the relay's `mirror.json` in `RELAY_KEY_DIR`, or, without it, one computed from the keys there. Read-only, safe while the relay runs. Reads only `RELAY_KEY_DIR`, `RELAY_KEY_ROTATION` and `RELAY_BATCH_MAX`. Needs a relay with `privacypass` that started once. |
| `otus-relay version` | Prints the version. |
| `otus-relay help` | Lists the commands. |

Exit status: 0 for success, 1 for a failure (including a bad setting), 2 for an unknown command.

## Open files

Each tunnel holds two sockets. Give the relay an open file limit of at least 32768. The systemd
unit sets `LimitNOFILE=65536` and the compose file sets `ulimits: nofile` to 65536. If you run the
binary another way, raise the limit there; with too few, the relay cannot accept new connections under load.
[Configuration](configuration.md#tunnel-limits) has the numbers.

## Upgrades

Releases are listed on [GitHub](https://github.com/otus-foss/relay-server/releases). Read the
release notes first.

```sh
# Docker. If you pinned the image by digest, put the new digest in the compose file first.
docker compose pull && docker compose up -d

# systemd: install the new binary, then
sudo systemctl restart otus-relay
```

On a stop the relay gives open tunnels `RELAY_SHUTDOWN_TIMEOUT` (30 seconds) to finish. A
tunnel that is cut is a failed image fetch in the app, nothing worse. Keys, spent tokens and
certificates stay in the state directory.

## Verify what you run

Images and release files are signed in GitHub Actions with [cosign](https://docs.sigstore.dev/),
without a long-lived key. You need cosign 3 or later.

Verify an image. A tag can move, so look up its digest first and verify that:

```sh
docker buildx imagetools inspect ghcr.io/otus-foss/relay-server:latest   # prints Digest: sha256:…

cosign verify ghcr.io/otus-foss/relay-server@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/otus-foss/relay-server/\.github/workflows/docker\.yml@refs/(heads/main|tags/v[0-9][^/]*)$'
```

Use the same digest in your compose file, so you run exactly what you checked:

```yaml
    image: ghcr.io/otus-foss/relay-server@sha256:<digest>
```

Each image also carries a signed SBOM per platform, in SPDX format:

```sh
cosign verify-attestation ghcr.io/otus-foss/relay-server@sha256:<digest> --type spdxjson \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/otus-foss/relay-server/\.github/workflows/docker\.yml@refs/(heads/main|tags/v[0-9][^/]*)$'
```

Verify a release download. Fetch `checksums.txt` and `checksums.txt.sigstore.json` from the
release, next to the archive:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/otus-foss/relay-server/\.github/workflows/release\.yml@refs/tags/v[0-9][^/]*$'
sha256sum --check --ignore-missing checksums.txt
```

The first command checks the signature on the list of checksums. The second checks your
archive against the list. Each archive also has an SBOM, `<archive>.sbom.json`.

### What the signature proves

The commands above prove that the file was built on GitHub's runners by a workflow file named
`docker.yml` or `release.yml` in this repository, running for `main` or for a version tag.

They do not prove that the workflow was the reviewed one. A tag carries its own copy of the
workflow files, so someone who may push a version tag could tag a commit that was never
reviewed, with a changed workflow, and its signature would still pass. What prevents this is
how the repository is set up: only maintainers may create version tags, `main` changes only
through reviewed pull requests, and the publishing jobs run in a protected environment.
[Releasing](releasing.md) lists these settings. The signing guarantee rests on them, and you
cannot inspect them from outside.

### A stricter check

If you do not want to rely on those settings, check that the signature belongs to a commit
that is on `main`. Find the commit of the release and confirm it is on `main`:

```sh
git clone https://github.com/otus-foss/relay-server && cd relay-server
commit=$(git rev-parse 'v1.2.3^{commit}')
git merge-base --is-ancestor "$commit" origin/main && echo "on main: $commit"
```

Then name the tag and the commit when you verify. The certificate records the commit whose
workflow file ran, so this passes only for a build of that reviewed commit:

```sh
cosign verify ghcr.io/otus-foss/relay-server@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/otus-foss/relay-server/.github/workflows/docker.yml@refs/tags/v1.2.3' \
  --certificate-github-workflow-sha "$commit"

cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/otus-foss/relay-server/.github/workflows/release.yml@refs/tags/v1.2.3' \
  --certificate-github-workflow-sha "$commit"
```

For an image built from `main`, such as `sha-<commit>`, the identity ends in
`@refs/heads/main` and the commit is the one in the tag.

## Check that it works

```sh
curl --silent --show-error https://relay.example.com/healthz
```

prints `ok` when the relay accepts tunnels.

On the server itself, `otus-relay healthcheck` asks the running relay the same question and
exits with status 0 when it answers. It reads only `RELAY_LISTEN_ADDR`,
`RELAY_PROXY_PROTOCOL_FROM`, `RELAY_PUBLIC_NAME` and `RELAY_UNSAFE_PLAINTEXT`. It connects to the
port of `RELAY_LISTEN_ADDR` on 127.0.0.1 (on `::1` for `[::]`, or on the listen address, if that
is a single address) and does not check the certificate, so it also works before an ACME
certificate is trusted. If the address it connects from is in `RELAY_PROXY_PROTOCOL_FROM`, it
first sends a PROXY header that says so, which keeps the relay from closing the connection. The container
image runs it as its Docker `HEALTHCHECK`; `docker compose ps` shows the result. Under systemd:

```sh
sudo systemd-run --pipe --quiet --collect -p EnvironmentFile=/etc/otus-relay/env \
  /usr/local/bin/otus-relay healthcheck && echo healthy
```

With a static token you can open a tunnel with curl. This fetches a page through the relay and
prints `200`:

```sh
TOKEN=<your token>
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' \
  --proxy https://relay.example.com:443 \
  --proxy-header "Proxy-Authorization: Bearer $TOKEN" \
  https://example.com/
```

Without the header the relay answers `407`. For a target that is not public, such as
`https://192.168.1.1/`, it answers `403`. curl reports both as a failed `CONNECT`, with the
reason on standard error. Also try the relay's own name as the target,
`https://relay.example.com/`: it must fail with `403` too. If that tunnel opens,
`RELAY_SELF_ADDRS` is missing an address.

## Point the app at the relay

In Otus Mail, open the privacy settings, choose your own relay for remote images, and enter
its address, `https://relay.example.com`, and the token. *Test connection* asks the relay's
`/healthz`. The app's own documentation has the exact names of the settings.

The app never falls back to a direct fetch. If your relay is down, images keep their
placeholders until it is back.
