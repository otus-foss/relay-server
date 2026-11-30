package privacypass

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// Client side of issuance (RFC 9578 sections 6.1 and 6.3), used by the reference client and the
// tests.

// IssuerKey is a token key as a client sees it in a directory.
type IssuerKey struct {
	Public    *rsa.PublicKey
	SPKI      []byte
	ID        [32]byte
	NotBefore int64
}

// ParseIssuerKey decodes a token-key value (base64url SPKI, with or without padding).
func ParseIssuerKey(tokenKey string, notBefore int64) (*IssuerKey, error) {
	der, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(tokenKey, "="))
	if err != nil {
		return nil, errMalformed
	}
	pk, err := ParseSPKI(der)
	if err != nil {
		return nil, err
	}
	return &IssuerKey{Public: pk, SPKI: der, ID: KeyID(der), NotBefore: notBefore}, nil
}

// Pending is a token request waiting for its blind signature.
type Pending struct {
	key    *IssuerKey
	client blindrsa.Client
	state  blindrsa.State
	input  []byte
	nonce  [NonceSize]byte
	digest [32]byte
}

// NewTokenRequest makes a TokenRequest for challenge (the encoded TokenChallenge) under key. It
// reads the nonce (32 bytes), then the PSS salt (48 bytes), then the blinding factor from random,
// which is normally crypto/rand.Reader.
func NewTokenRequest(key *IssuerKey, challenge []byte, random io.Reader) (*TokenRequest, *Pending, error) {
	c, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, key.Public)
	if err != nil {
		return nil, nil, err
	}
	p := &Pending{key: key, client: c, digest: sha256.Sum256(challenge)}
	if _, err := io.ReadFull(random, p.nonce[:]); err != nil {
		return nil, nil, err
	}
	p.input = tokenInput(p.nonce[:], p.digest[:], key.ID[:])
	blinded, state, err := c.Blind(random, p.input)
	if err != nil {
		return nil, nil, err
	}
	if len(blinded) != Nk {
		return nil, nil, errMalformed
	}
	p.state = state
	r := &TokenRequest{TruncatedKeyID: key.ID[31]}
	copy(r.BlindedMsg[:], blinded)
	return r, p, nil
}

// Input returns the token_input the request signs.
func (p *Pending) Input() []byte { return append([]byte(nil), p.input...) }

// Finalize unblinds a TokenResponse and returns the token. It fails when the signature does not
// verify.
func (p *Pending) Finalize(blindSig []byte) (*Token, error) {
	if len(blindSig) != TokenResponseSize {
		return nil, errMalformed
	}
	sig, err := p.client.Finalize(p.state, blindSig)
	if err != nil {
		return nil, err
	}
	t := &Token{Nonce: p.nonce, ChallengeDigest: p.digest, KeyID: p.key.ID}
	if copy(t.Authenticator[:], sig) != Nk {
		return nil, errMalformed
	}
	if verifyToken(p.key.Public, t) != nil {
		return nil, errors.New("privacypass: token does not verify")
	}
	return t, nil
}
