// Package privacypass implements the relay's Privacy Pass issuer and origin: token type 0x0002
// (RFC 9578 section 6, blind RSA 2048 with SHA-384 and PSS, RFC 9474
// RSABSSA-SHA384-PSS-Deterministic), the issuer HTTP endpoints, proof of work, issuance limits, key
// rotation and the spent-nonce store. See docs/protocol.md for the wire contract.
//
// Nothing in this package logs token data, nonces or client addresses.
//
// Operations: an Issuer owns its key directory. Two relays must never share one: they would
// keep separate spent-nonce stores (so a token could be spent once on each) and rotate keys
// independently. New takes an exclusive flock(2) on KeyDir/.lock before it touches anything in the
// directory and holds it until Close, so a second Issuer on the same directory fails to start
// without changing it ("another relay is using RELAY_KEY_DIR"). ExportMirror only reads and takes
// no lock. When the next key is made (as soon as the current key starts issuing), the operator
// has until two days before its not-before to publish MirrorDocument (or ExportMirror) at the key
// mirror; the directory names the key only from then on.
//
// The issuance limiter and the proof-of-work HMAC key and used-challenge table live in memory
// only. A restart resets every client's issuance budget and invalidates outstanding challenges;
// keys, spent nonces and the per-key issued count are on disk and survive it.
package privacypass

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
)

// TokenType is the only token type the relay issues and accepts: blind RSA (2048-bit).
const TokenType uint16 = 0x0002

// Sizes of the token type 0x0002 structures, in bytes.
const (
	// Nk is the size of an RSA-2048 signature, blinded message and blind signature.
	Nk = 256
	// NonceSize is the size of Token.nonce.
	NonceSize = 32
	// TokenSize is the size of a Token: type, nonce, challenge digest, key id, authenticator.
	TokenSize = 2 + NonceSize + 32 + 32 + Nk
	// TokenInputSize is the size of the signed part of a Token.
	TokenInputSize = TokenSize - Nk
	// TokenRequestSize is the size of a TokenRequest: type, truncated key id, blinded message.
	TokenRequestSize = 2 + 1 + Nk
	// TokenResponseSize is the size of a TokenResponse: the blind signature.
	TokenResponseSize = Nk
	// saltSize is the PSS salt length for SHA-384.
	saltSize = 48
)

// Media types of the issuance endpoints.
const (
	MediaTokenRequest    = "application/private-token-request"
	MediaTokenResponse   = "application/private-token-response"
	MediaBatchRequest    = "application/x-otus-private-token-batch-request"
	MediaBatchResponse   = "application/x-otus-private-token-batch-response"
	MediaIssuerDirectory = "application/private-token-issuer-directory"
)

var (
	errMalformed = errors.New("privacypass: malformed")
	errKeyType   = errors.New("privacypass: key is not RSA-2048 with e=65537")
)

// TokenChallenge returns the encoded TokenChallenge (RFC 9577 section 2.1.1) the relay uses for
// every token: issuer_name and origin_info are both name, redemption_context is empty.
func TokenChallenge(name string) []byte {
	b := make([]byte, 0, 7+2*len(name))
	b = binary.BigEndian.AppendUint16(b, TokenType)
	b = binary.BigEndian.AppendUint16(b, uint16(len(name))) //nolint:gosec // name length is checked by validName
	b = append(b, name...)
	b = append(b, 0)                                        // empty redemption_context
	b = binary.BigEndian.AppendUint16(b, uint16(len(name))) //nolint:gosec // as above
	b = append(b, name...)
	return b
}

// validName reports whether name can be used as issuer_name and origin_info.
func validName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7f || c == '"' || c == ',' || c == '/' {
			return false
		}
	}
	return true
}

// Token is a parsed type 0x0002 token.
type Token struct {
	Nonce           [NonceSize]byte
	ChallengeDigest [32]byte
	KeyID           [32]byte
	Authenticator   [Nk]byte
}

// ParseToken parses the raw bytes of a token. It checks the size and the token type only.
func ParseToken(b []byte) (*Token, error) {
	if len(b) != TokenSize || binary.BigEndian.Uint16(b) != TokenType {
		return nil, errMalformed
	}
	t := &Token{}
	b = b[2:]
	b = b[copy(t.Nonce[:], b):]
	b = b[copy(t.ChallengeDigest[:], b):]
	b = b[copy(t.KeyID[:], b):]
	copy(t.Authenticator[:], b)
	return t, nil
}

// Input returns token_input: the token without its authenticator, which is what the issuer signs.
func (t *Token) Input() []byte {
	return tokenInput(t.Nonce[:], t.ChallengeDigest[:], t.KeyID[:])
}

// Marshal returns the token's wire encoding.
func (t *Token) Marshal() []byte {
	b := make([]byte, 0, TokenSize)
	b = append(b, t.Input()...)
	return append(b, t.Authenticator[:]...)
}

// AuthorizationValue returns the Proxy-Authorization header value that carries the token.
func (t *Token) AuthorizationValue() string {
	return `PrivateToken token="` + base64.RawURLEncoding.EncodeToString(t.Marshal()) + `"`
}

func tokenInput(nonce, digest, keyID []byte) []byte {
	b := make([]byte, 0, TokenInputSize)
	b = binary.BigEndian.AppendUint16(b, TokenType)
	b = append(b, nonce...)
	b = append(b, digest...)
	return append(b, keyID...)
}

// TokenRequest is a parsed type 0x0002 TokenRequest.
type TokenRequest struct {
	TruncatedKeyID byte
	BlindedMsg     [Nk]byte
}

// ParseTokenRequest parses one TokenRequest. It checks the size and the token type.
func ParseTokenRequest(b []byte) (*TokenRequest, error) {
	if len(b) != TokenRequestSize || binary.BigEndian.Uint16(b) != TokenType {
		return nil, errMalformed
	}
	r := &TokenRequest{TruncatedKeyID: b[2]}
	copy(r.BlindedMsg[:], b[3:])
	return r, nil
}

// Marshal returns the request's wire encoding.
func (r *TokenRequest) Marshal() []byte {
	b := make([]byte, 0, TokenRequestSize)
	b = binary.BigEndian.AppendUint16(b, TokenType)
	b = append(b, r.TruncatedKeyID)
	return append(b, r.BlindedMsg[:]...)
}

// MaxBatchLimit is the largest batch whose request fits in the relay's 64 KiB body limit.
const MaxBatchLimit = (64<<10 - 2) / TokenRequestSize

// Batch errors tell a framing problem (400) from a bad token request (422).
var (
	errBatchFraming = errors.New("privacypass: bad batch framing")
	errBatchRequest = errors.New("privacypass: bad token request in batch")
)

// ParseBatchRequest parses an Otus batch request body: count (u16 big endian) followed by count
// TokenRequests. count must be between 1 and max. It returns errBatchFraming when the count or the
// length is wrong and errBatchRequest when a TokenRequest has the wrong token type.
func ParseBatchRequest(b []byte, maxCount int) ([]*TokenRequest, error) {
	if len(b) < 2 {
		return nil, errBatchFraming
	}
	n := int(binary.BigEndian.Uint16(b))
	if n < 1 || n > maxCount || len(b) != 2+n*TokenRequestSize {
		return nil, errBatchFraming
	}
	out := make([]*TokenRequest, n)
	for i := range out {
		off := 2 + i*TokenRequestSize
		r, err := ParseTokenRequest(b[off : off+TokenRequestSize])
		if err != nil {
			return nil, errBatchRequest
		}
		out[i] = r
	}
	return out, nil
}

// MarshalBatchRequest encodes requests as an Otus batch request body.
func MarshalBatchRequest(reqs []*TokenRequest) []byte {
	b := make([]byte, 0, 2+len(reqs)*TokenRequestSize)
	b = binary.BigEndian.AppendUint16(b, uint16(len(reqs))) //nolint:gosec // callers keep batches under MaxBatchLimit
	for _, r := range reqs {
		b = append(b, r.Marshal()...)
	}
	return b
}

// The AlgorithmIdentifier RFC 9578 section 6.5 requires in the SPKI of a token key: id-RSASSA-PSS
// with hashAlgorithm SHA-384, maskGenAlgorithm MGF1 with SHA-384 and saltLength 48.
var pssAlgorithmID = []byte{
	0x30, 0x3d,
	0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, // id-RSASSA-PSS
	0x30, 0x30,
	0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, // [0] sha384
	0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, // [1] mgf1
	0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, //     with sha384
	0xa2, 0x03, 0x02, 0x01, 0x30, // [2] saltLength 48
}

type spki struct {
	Algorithm asn1.RawValue
	PublicKey asn1.BitString
}

// MarshalSPKI returns the DER SubjectPublicKeyInfo of pk with the RSASSA-PSS parameters RFC 9578
// section 6.5 requires. Its SHA-256 is the token_key_id.
func MarshalSPKI(pk *rsa.PublicKey) ([]byte, error) {
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	der := x509.MarshalPKCS1PublicKey(pk)
	return asn1.Marshal(spki{
		Algorithm: asn1.RawValue{FullBytes: pssAlgorithmID},
		PublicKey: asn1.BitString{Bytes: der, BitLength: 8 * len(der)},
	})
}

// ParseSPKI parses a token key SPKI. It accepts only the exact AlgorithmIdentifier MarshalSPKI
// writes and RSA-2048 keys with e=65537.
func ParseSPKI(der []byte) (*rsa.PublicKey, error) {
	var s spki
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil || len(rest) != 0 {
		return nil, errMalformed
	}
	if !bytes.Equal(s.Algorithm.FullBytes, pssAlgorithmID) || s.PublicKey.BitLength%8 != 0 {
		return nil, errMalformed
	}
	pk, err := x509.ParsePKCS1PublicKey(s.PublicKey.Bytes)
	if err != nil {
		return nil, errMalformed
	}
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	// Require the canonical encoding so that the key id is well defined.
	again, err := MarshalSPKI(pk)
	if err != nil || !bytes.Equal(again, der) {
		return nil, errMalformed
	}
	return pk, nil
}

func checkPublicKey(pk *rsa.PublicKey) error {
	if pk == nil || pk.N == nil || pk.N.BitLen() != 8*Nk || pk.E != 65537 {
		return errKeyType
	}
	return nil
}

// KeyID returns token_key_id: SHA-256 of the SPKI.
func KeyID(spkiDER []byte) [32]byte { return sha256.Sum256(spkiDER) }

// lessThan reports whether the big-endian number b is less than n.
func lessThan(b []byte, n *big.Int) bool {
	return new(big.Int).SetBytes(b).Cmp(n) < 0
}
