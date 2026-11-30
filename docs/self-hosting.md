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

Expose the relay directly. Do not put an HTTP reverse proxy, a CDN or a TLS-terminating load
balancer in front of it. The app expects the relay itself to answer TLS and `CONNECT`, and the
relay counts its limits per client address, so it has to see the real one.

## Quick start with Docker Compose

This runs a relay with a Let's Encrypt certificate and one shared secret.

1. Create an `A` record for your name, and an `AAAA` record if the server has IPv6.
2. Copy [`docker-compose.yml`](../docker-compose.yml) to the server and replace
   `relay.example.com` with your name.
3. Make a secret, in a file named `.env` next to it:

   ```sh
   echo "RELAY_STATIC_TOKENS=$(openssl rand -hex 32)" > .env
   chmod 600 .env
   ```

4. Start it:

   ```sh
   docker compose up -d
   ```

5. [Check that it works](#check-that-it-works).

The compose file runs the container with a read-only root file system, no Linux capabilities
and no way to gain privileges. Certificates and keys live in the `relay-data` volume, so they
survive upgrades.

Things to know about Docker:

- **Port 443 without root.** The relay runs as user 65532 and still binds port 443. Docker
  allows that inside a container: it sets `net.ipv4.ip_unprivileged_port_start=0` there. If your
  runtime does not, set `RELAY_LISTEN_ADDR=:8443` and publish `443:8443`.
- **Your own addresses.** Inside a container the relay cannot see the server's public
  addresses. Set `RELAY_SELF_ADDRS` to them, so a tunnel cannot loop back to the relay or reach
  other services on the server.
- **Client addresses.** The relay counts its limits per client address. With the default bridge
  network Docker passes the real address through. Some setups, such as rootless Docker or IPv6
  through Docker's userland proxy, show every client as one internal address. Then all clients
  share one limit.
- **Image tags.** `latest` is the newest release. `1.2.3` and `1.2` name a release. `main` is
  the newest commit, and `sha-<commit>` names one commit. For a server you care about,
  [verify the image](#verify-what-you-run) and pin it by digest.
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
sudo install -D -m 0600 deploy/env.example /etc/otus-relay/env
sudo install -m 0644 deploy/otus-relay.service /etc/systemd/system/otus-relay.service
```

Edit `/etc/otus-relay/env`: set `RELAY_PUBLIC_NAME` and put a secret in `RELAY_STATIC_TOKENS`
(`openssl rand -hex 32` makes one). Then start the relay:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now otus-relay
systemctl status otus-relay
```

If a setting is wrong, the relay does not start. `journalctl -u otus-relay` shows which variable
to fix.

[The unit](../deploy/otus-relay.service) runs the relay as a throwaway user with one privilege,
binding port 443. The file system is read-only for it except `/var/lib/otus-relay`, where
systemd keeps its certificates and keys. The env file stays at mode `0600` and owned by root:
systemd reads it, the relay's user cannot.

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

Restart the relay after you renew the files.

## DNS and firewall

| Direction | What | Why |
|---|---|---|
| In | TCP 443 from anywhere | The app, and the ACME check. |
| Out | TCP 443 to anywhere | Tunnels to image hosts, and ACME. |
| Out | DNS, to your resolver | The relay resolves image host names itself. |

Nothing else is needed. The relay only opens tunnels to port 443 and refuses private, local
and cloud metadata addresses on its own. A firewall that also blocks outgoing traffic to your
private networks is a good second line.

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
per day. On a private relay you may relax both.

Run one relay per key directory and per name. Two relays that share a name but not the list of
spent tokens would each accept the same token once.

### The key mirror

A relay could give each user a different key and recognise them by it. To rule that out, you
can publish your key list a second time, at a place you do not serve from the relay: the key
mirror. The app fetches the mirror through a tunnel of your relay, so the fetch hides the user
and the relay cannot change the answer. If the relay's directory names a key that the mirror
does not, the app stops using the relay and says so.

A mirror is optional. Without one the app skips this check. A public repository on GitHub works
well: the file has a stable `https://` address and a public history.

1. Start the relay once, so it makes its keys.
2. Print the key list:

   ```sh
   otus-relay keys mirror > relay.example.com.json
   # Docker:
   docker compose exec relay otus-relay keys mirror > relay.example.com.json
   # systemd, with the settings from the env file:
   sudo systemd-run --pipe --quiet -p EnvironmentFile=/etc/otus-relay/env \
     /usr/local/bin/otus-relay keys mirror > relay.example.com.json
   ```

3. Publish the file at the mirror address, and set `RELAY_KEY_MIRROR` to that address. The
   relay never fetches it. The setting records where the list is.
4. Do this again once per rotation period. The list changes when the relay makes its next key,
   which is a full period before that key issues. The key appears in the relay's directory 2
   days before it issues. The mirror must have it by then. With the defaults you have 28 days.

Put a reminder in your calendar, or run step 2 from a timer and publish when the output changes.
If the mirror falls behind, apps stop using your relay until you update it.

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

## Upgrades

Releases are listed on [GitHub](https://github.com/otus-foss/relay-server/releases). Read the
release notes first.

```sh
# Docker
docker compose pull && docker compose up -d

# systemd: install the new binary, then
sudo systemctl restart otus-relay
```

On a stop the relay gives open tunnels `RELAY_SHUTDOWN_TIMEOUT` (30 seconds) to finish. A
tunnel that is cut is a failed image fetch in the app, nothing worse. Keys, spent tokens and
certificates stay in the state directory.

## Verify what you run

Images and release files are signed in GitHub Actions with [cosign](https://docs.sigstore.dev/),
without a long-lived key. The signature proves that a file was built by this repository's
workflow, from `main` or from a release tag. You need cosign 3 or later.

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

## Check that it works

```sh
curl https://relay.example.com/healthz
```

prints `ok` when the relay accepts tunnels.

With a static token you can open a tunnel with curl. This fetches a page through the relay and
prints `200`:

```sh
TOKEN=<your token>
curl --silent --output /dev/null --write-out '%{http_code}\n' \
  --proxy https://relay.example.com:443 \
  --proxy-header "Proxy-Authorization: Bearer $TOKEN" \
  https://example.com/
```

Without the header the relay answers `407`. For a target that is not public, such as
`https://192.168.1.1/`, it answers `403`. curl reports both as a failed `CONNECT`.

## Point the app at the relay

In Otus Mail, open the privacy settings, choose your own relay for remote images, and enter
its address, `https://relay.example.com`, and the token. *Test connection* asks the relay's
`/healthz`. The app's own documentation has the exact names of the settings.

The app never falls back to a direct fetch. If your relay is down, images keep their
placeholders until it is back.
