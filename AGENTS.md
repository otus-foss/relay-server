# Otus relay server: engineering rules

- Read [docs/protocol.md](docs/protocol.md) before changing behavior. The app depends on it; a
  change to the wire format needs a matching change in otus-foss/mail.
- Go, standard library first. Every dependency needs a reason in the pull request.
- Privacy rules are hard requirements: no logging of client IPs, destination hosts, tokens, or
  per-tunnel records, ever, including in errors and panics.
- Security-sensitive code (dialer and address checks, token verification, parsing) needs tests,
  and parsers need fuzz tests.
- Run `make check` before handing work back. Never report an unrun check as passing.
- Commit messages follow Conventional Commits (`feat(relay): ...`), imperative, plain words.
