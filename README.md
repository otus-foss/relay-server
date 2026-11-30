# Otus relay server

A blind HTTPS CONNECT relay that lets [Otus Mail](https://github.com/otus-foss/mail) download the
remote images in your mail without the image hosts learning your IP address. The app runs its own
TLS session with each image host inside the tunnel, so the relay never sees image URLs, tracking
tokens, cookies or images.

Using a relay is optional in the app. You can use the default Otus relay, or run your own with this
repository.

- [Protocol](docs/protocol.md): the contract between the app and a relay.
- Self-hosting guide, threat model and configuration: coming with the first release.

## License

[GNU Affero General Public License, version 3 or later](LICENSE).
