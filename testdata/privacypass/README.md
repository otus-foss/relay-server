# Privacy Pass interop vectors

`vectors.json` lets an app implementation (the Otus Mail Kotlin client) check its Privacy Pass code
against the relay byte for byte. It is generated deterministically by `TestInteropVectors` in
`internal/privacypass`:

```sh
go test ./internal/privacypass -run TestInteropVectors          # checks the file is in sync
go test ./internal/privacypass -run TestInteropVectors -update  # rewrites it
```

The test also feeds every vector token to a real issuer that uses the vector key and expects it to
be accepted. The wire contract is [docs/protocol.md](../../docs/protocol.md).

The key is a test key. Never use it for a real relay.

## Encodings

- `*_hex`: lowercase hex of the raw bytes.
- base64url (RFC 4648 section 5) as it appears on the wire:
  - `token_challenge_base64url`, `key.token_key` and the values inside `key.proxy_authenticate`
    **with** padding, as RFC 9577 and RFC 9578 require. The SPKI is 342 bytes and never has
    padding; the TokenChallenge for `relay.otusfoss.com` is 43 bytes and ends in `==`.
  - `token_base64url`, the PoW challenge and the PoW solution **without** padding. A token is
    354 bytes and needs no padding either way.

## Top level

| Field | Meaning |
|---|---|
| `issuer_name` | `RELAY_PUBLIC_NAME`. Used as both `issuer_name` and `origin_info`. |
| `token_challenge_hex` | The relay's fixed TokenChallenge (RFC 9577 section 2.1.1): `token_type` (`0x0002`), `issuer_name` with a 2-byte length, empty `redemption_context` (1-byte length `0x00`), `origin_info` with a 2-byte length. |
| `token_challenge_base64url` | The same, as it appears in `Proxy-Authenticate`. |
| `challenge_digest_hex` | SHA-256 of the TokenChallenge bytes. Every token carries it. |
| `batch_request_hex` | Body of `POST /v1/token-batch` for the three token requests below: `count` (u16 big endian) then the TokenRequests in order. |
| `batch_response_hex` | Body of the batch response: the three `blind_sig` values in request order. |

## `key`

| Field | Meaning |
|---|---|
| `private_key_pem` | The issuer key, PKCS#8 PEM, RSA-2048, e = 65537. |
| `token_key` | The `token-key` value in the directory: base64url of the SPKI. |
| `token_key_spki_hex` | The SPKI DER: algorithm id-RSASSA-PSS with SHA-384, MGF1-SHA-384, salt length 48 (RFC 9578 section 6.5). |
| `token_key_id_hex` | `token_key_id` = SHA-256 of the SPKI DER. |
| `truncated_token_key_id` | Its last byte, as sent in a TokenRequest. |
| `not_before` | When the key starts issuing, unix seconds, as in the directory. |
| `directory_json` | `GET /.well-known/private-token-issuer-directory` with this key only. |
| `proxy_authenticate` | The `Proxy-Authenticate` value a `407` carries for this key. |

## `tokens` (three)

Each entry is one issuance run with fixed randomness. A client given `nonce_hex`, `salt_hex` and
`blind_hex` must produce every later value exactly.

| Field | Meaning |
|---|---|
| `nonce_hex` | The 32-byte client nonce. |
| `salt_hex` | The 48-byte PSS salt used when encoding `token_input` (EMSA-PSS, SHA-384, MGF1-SHA-384). |
| `blind_hex` | The blinding factor `r` (256 bytes, big endian, `0 < r < n`). `blinded_msg = encoded_msg * r^e mod n`. This is the `blind` field of RFC 9578 Appendix A.2. |
| `blind_inverse_hex` | `r^-1 mod n`, used in finalization: `sig = blind_sig * r^-1 mod n`. This is the `inv` field of RFC 9474 Appendix A. |
| `token_input_hex` | `0x0002 \|\| nonce \|\| challenge_digest \|\| token_key_id` (98 bytes): the message that is signed. With the deterministic variant there is no message prefix. |
| `blinded_msg_hex` | RSABSSA Blind output (256 bytes). |
| `token_request_hex` | `0x0002 \|\| truncated_token_key_id \|\| blinded_msg` (259 bytes): body of `POST /token-request`. |
| `blind_sig_hex` | The TokenResponse (256 bytes): the issuer's `blinded_msg^d mod n`. |
| `authenticator_hex` | The finalized signature: RSASSA-PSS (SHA-384, MGF1-SHA-384, salt 48) over `token_input`. |
| `token_hex` | `token_input \|\| authenticator` (354 bytes). |
| `token_base64url` | The token, base64url without padding. |
| `proxy_authorization` | The full `Proxy-Authorization` header value for `CONNECT`. |

## `pow`

The Otus proof of work. The client gets `{"challenge": ..., "bits": ...}` from
`GET /v1/pow-challenge` and must find an 8-byte `solution` such that

```
SHA-256(challenge_bytes || solution_bytes)
```

starts with `bits` zero bits, counting from the most significant bit of the first byte of the hash.
`challenge_bytes` are the 72 raw bytes decoded from the base64url `challenge` string, not the
string itself. The client sends `Otus-PoW: <challenge>.<solution>`, the challenge exactly as
received and the solution as base64url without padding (11 characters).

| Field | Meaning |
|---|---|
| `hmac_key_hex` | The relay's HMAC key for this example. A real relay makes a random one at startup; clients never see it. |
| `challenge_hex` | `random (32) \|\| expiry (8, unix seconds, big endian) \|\| HMAC-SHA256(key, random \|\| expiry) (32)`. Clients treat it as opaque. |
| `challenge` | The same, base64url without padding (96 characters), as in the JSON. |
| `expiry` | The expiry inside the challenge: issue time plus 5 minutes. |
| `bits` | The difficulty for this example. The default relay uses 22. |
| `solution_hex`, `solution_base64url` | The smallest solution, counting up from zero as a big-endian u64. Any solution with enough zero bits is valid. |
| `hash_hex` | `SHA-256(challenge_bytes \|\| solution_bytes)`. |
| `otus_pow_header` | The `Otus-PoW` header value. |
| `challenge_json` | The `GET /v1/pow-challenge` body for this challenge. |
