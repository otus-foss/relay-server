# Threat model

What the relay protects, from whom, and where the protection stops. The design and its
requirements come from [mail #152](https://github.com/otus-foss/mail/issues/152), which also
describes the app's side. [The protocol](protocol.md) has the exact rules.

## What the relay is for

When a mail app loads a remote image, the image host learns the reader's IP address and the
time. Senders use that to track who opened a message, where, and how often.

With a relay, Otus Mail fetches images in the background when mail syncs, through a tunnel. The
image host sees the relay's address instead of the reader's. Opening a message later shows the
images from a local cache and does not contact the image host.

The relay hides **your IP address from image hosts**, and **when and how often you read** from
senders. It is not an anonymity network. It is one hop, run by one operator, and that operator
sees your address. Do not expect what Tor gives.

## Who sees what

| | Your IP address | Which image host | The image URL, cookies and image | Timing and size |
|---|---|---|---|---|
| **Image host** | No. It sees the relay's address. | Yes | Yes | Yes, of the background fetch. |
| **Relay operator** | Yes | Yes, name and port | No | Yes |
| **Your network** (ISP, Wi-Fi) | Yes | No. It sees a TLS connection to the relay. | No | Yes |
| **The relay's network** (its hosting provider and the networks upstream) | Yes. It sees the source address of every connection to the relay. | Yes, from the address and the TLS handshake | No | Yes |
| **Otus** | Only as operator of the default relay | Only as operator | No | Only as operator |

Why the relay cannot see more: after `CONNECT`, the app runs its own TLS session with the image
host inside the tunnel and checks the host's certificate. The relay copies encrypted bytes. It
cannot read or change a URL, a header, a cookie or an image, and it cannot pretend to be the
image host. It can only drop or delay a tunnel. The relay never receives your mail, your
address book, your mailbox password or your email address.

The relay's hosting provider and the networks upstream of it see both sides of the relay: the
source address of each connection to the relay, and the image host of each connection the relay
makes. They can link the two by timing and size, without the operator's help or knowledge. The
relay cannot prevent this. Choosing a relay means choosing its operator and where it is hosted.

Otus makes the app and runs the default relay, `relay.otusfoss.com`. As operator of that relay,
Otus sees what every relay operator sees. If you do not want to trust Otus with that, run your
own relay, or keep remote images off.

## What the relay operator can do

The operator sees, for every tunnel: the client's IP address, the image host's name, the time,
and the number of bytes. That is enough to list which newsletters, shops and services send mail
to an address, and when the device syncs.

The released relay records none of it:

- Logging is off by default. With logging on, the relay logs errors and startup events, never
  client addresses, destination hosts, tokens or per-tunnel records. This also holds for errors
  and panics.
- Metrics are off by default and are counters only: tunnels, refusals by reason, bytes, tokens.
- Limits are counted per client, but the tables hold a keyed hash of the address, not the
  address. The key is random, lives in memory, and changes at every start.
- The list of spent tokens holds random numbers that say nothing about who spent them.

This is a promise about the software, not a technical barrier. An operator can run changed
code, or capture packets next to the relay. Images and binaries are signed and the source is
public, but nobody can check from outside what a server really runs. **Using a relay means
trusting its operator** not to record what passes. Running your own removes that trust, at a
price described under [remaining risks](#remaining-risks).

## What tokens hide, and what they do not

A public relay needs to know that a client may use it, or it becomes a free proxy for anyone.
An account or a personal secret would do, but it would also be a name tag on every tunnel. The
default relay uses [Privacy Pass](protocol.md#privacy-pass) tokens instead.

What they give:

- **No identity.** There is no account. To get tokens the app solves a small puzzle that costs
  CPU time, not personal data.
- **Tunnels cannot be linked to issuance.** The relay signs tokens blindly: it never sees the
  token it signs. When a token comes back to open a tunnel, the relay can check its own
  signature but cannot tell which request it came from.
- **Tunnels cannot be linked to each other by the token.** Each token opens one tunnel and looks
  like every other token under the same key. A phone that moves from Wi-Fi to mobile data shows
  up as two unrelated clients.
- **No link through TLS.** Session resumption is off on both sides, and the app uses separate
  connections for fetching tokens and for tunnels.

What they do not give:

- **They do not hide your IP address from the relay.** The relay sees it when the app fetches
  tokens and again on every tunnel. Tunnels from one address can be grouped by that address,
  whatever the tokens say.
- **Timing can link.** If an app fetched tokens and spent them a second later, the two events
  would line up. The app keeps a pool and refills it at a random time, not right before a
  sync. On a relay with few users this helps less.
- **Issuance is counted per address.** The relay limits tokens per client address per day (one
  IPv4 address, or one IPv6 /56). So it knows, in memory and as a keyed hash, how many tokens an
  address took today. People behind one shared address also share one limit.
- **The key is visible.** A token names the key that signed it. All users of a key look alike,
  but users of different keys do not. See the next section.

Static tokens are different. A secret that only you hold names you on every tunnel. A secret
shared by a group names the group. That is fine for a relay you run for yourself or for people
you know, where the operator knows the users anyway.

## Key consistency

A dishonest relay could hand each user a different signing key. Every token would then carry
its user's key, and the tokens would be name tags again. This is the key consistency attack.

The app refuses a key directory with more than 3 keys, which is what an honest rotation needs,
and it remembers the keys it has seen. That alone does not stop the attack. A relay can serve
each client its own small directory, and no client ever sees more than 3 keys.

The defence is the key mirror. An operator publishes its key list a second time at an
independent place. For the Otus relay that is a file in a public GitHub repository, with a
public history. The mirror makes the key list public and auditable: anyone can fetch it and
compare it with what the relay serves them. The app does that comparison for every user:

- The app fetches the mirror **through a tunnel of the same relay**. The fetch hides the user
  from the mirror's host, and the relay cannot change the answer, because the tunnel carries
  TLS to that host.
- If the relay's directory names a key that the mirror does not, the app stops using the relay
  and says so.
- The app takes the key it gets tokens for from the mirror, not from the relay's directory: the
  newest key whose start time has passed. The directory must list the same key, or the app stops
  using the relay. So the relay cannot pick which listed key a user's tokens carry.
- The app refuses a mirror listing more than 3 keys.
- A key counts as confirmed for 24 hours after a mirror fetch that listed it. While the mirror
  cannot be fetched, the app uses only keys confirmed in the last 24 hours, then stops using the
  relay until a fetch succeeds; before its first successful fetch it does not use the relay at
  all. So a relay gains nothing lasting by blocking the fetch, and nothing by publishing a long
  list.

What this does and does not prove:

- The operator writes the mirror. It is a public statement, not a proof of honesty, and nothing
  on the relay limits what the operator writes there. The limit is the app's: at most 3 keys,
  the same list for everyone, and a history that shows every change.
- It bounds the attack and does not end it. Every app asks for tokens under the one issuing key
  the mirror names, so a relay cannot split its users by key while the mirror is current. A
  relay that blocks the mirror for some users can keep them on keys confirmed earlier for up
  to 24 hours, which sorts users at most by when they last fetched the mirror, into the few keys
  a mirror may list. That is far from one name tag per user, and it is not nothing.
- A relay without a mirror gets no such check. That is the normal case for a self-hosted
  relay, where you are the operator.
- The mirror's host has to be honest too, or at least not work together with the relay.

## What senders see: false opens

Senders embed images with unique URLs. A fetch of that URL tells them the message reached a
mail app, whatever address it comes from. The relay does not change that, and nothing can,
short of not loading images.

What changes is what the fetch means:

- The app fetches images when mail syncs, for read and unread mail alike. The sender sees a
  fetch soon after delivery, from the relay's address.
- Opening, reopening or scrolling a message does not contact the image host. The sender does
  not learn whether you read the message, when, how often, or where you were.

To a sender's tracking system the background fetch looks like an open. These are **false
opens**. A sender may believe you read a message that you never opened, send a follow-up
because of it, or stop sending reminders. Tracking services may or may not filter such fetches.
Otus cannot control that. The protection is that read and unread mail get the same treatment,
so a fetch says nothing about reading.

A fetch still shows that the address is live and roughly when the device synced.

## Abuse and SSRF

A relay makes connections for other people. Without limits that is dangerous in two directions.

**Reaching inward (SSRF).** A client could ask for a tunnel to the relay's own network: a
database, an admin page, a cloud metadata service that hands out credentials. The relay
refuses these:

- It resolves the name itself and checks the address at the moment of connecting, so a DNS
  answer cannot be swapped between check and use.
- It refuses loopback, private, link-local, carrier NAT, multicast and reserved ranges, IPv6
  forms that wrap such an IPv4 address, and cloud metadata addresses. An operator's allow list
  is for test networks: it takes loopback and private ranges only, and cannot open the
  metadata addresses.
- It refuses its own addresses, and any ranges the operator adds. In a container, and behind
  NAT, the relay cannot see its public addresses, and the operator has to name them.
- One gap the operator has to close: a NAT64 gateway with a network-specific prefix. The relay
  cannot tell such an address from a public IPv6 address. The operator adds the prefix to the
  deny list.

**Reaching outward (open proxy).** A client could use the relay to hide while it attacks
others, or as a free VPN. The relay narrows what a tunnel is good for:

- Every tunnel needs a token, checked before any DNS lookup or connection. The relay refuses
  to start without authentication, or without TLS, on a listener that is not loopback, unless
  the operator overrides that for a closed test network.
- Port 443 only.
- After `200`, the client's first bytes must be a TLS handshake. SSH, plain HTTP and most VPN
  protocols end there.
- A tunnel carries at most 16 MiB, lives at most 60 seconds, and closes after 15 seconds of
  silence. There are limits per client and for the whole relay.
- Tokens cost proof of work and are limited per address and day.

What remains: anyone with tokens can make short HTTPS connections to public hosts from the
relay's address. The relay cannot see what they carry. An operator of a public relay should
expect some misuse and the abuse reports that follow, and should keep the limits tight.

## Remaining risks

- **Unique URLs still identify you.** The image host knows which recipient a URL belongs to.
  The relay hides where you are, not that your mail app fetched the image.
- **The operator and an image host could work together.** The operator knows address, host and
  time. The host knows URL and time. Together they link an IP address to a recipient. One hop
  cannot prevent this. A second hop run by someone independent could, and is not part of this
  release.
- **Traffic size and timing are visible.** Tunnels are not padded. Someone who watches both
  sides of the relay can match connections by time and size. The relay's hosting provider is
  always in that position.
- **The relay is a single place to watch.** It sees the image hosts of all its users. It can be
  hacked, or its operator can be ordered to record. Whoever controls it sees what the operator
  sees, and no more: never content.
- **A relay with few users hides less.** If you are the only user of your own relay, every
  image host sees the same address for all your mail, and that address is yours alone. It hides
  your home network and your movements, not that the fetches belong together. A relay shared
  by many people hides you in the crowd, and asks you to trust its operator.
- **A trusted TLS router can claim any client address.** With `RELAY_PROXY_PROTOCOL_FROM` the
  relay takes each client's address from a header that the router sends. The router, or anything
  else that connects from its address, can put any address there, to escape the limits per
  client or to use up another client's. The router cannot read the tunnels, because it forwards
  TLS without decrypting it, but it sees client addresses and timing as the relay does. Trust
  only a router you run, and keep the relay's port closed to everything else.
- **DNS.** The relay looks up image host names with its own resolver. The resolver sees the
  names, coming from the relay, not from you.
- **Blocking.** Image hosts can block or slow a relay's address. Images then keep their
  placeholders. The app never falls back to a direct fetch.
- **Other remote content.** The relay carries what the app chooses to fetch. What the app
  fetches, and what it blocks, is part of the app's design in
  [mail #152](https://github.com/otus-foss/mail/issues/152).
