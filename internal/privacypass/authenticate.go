package privacypass

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"errors"
	"slices"

	"github.com/otus-foss/relay-server/internal/auth"
)

var _ auth.Authenticator = (*Issuer)(nil)

// Authenticate checks a Proxy-Authorization value carrying a Privacy Pass token and spends the
// token. It returns nil only after the nonce is durably recorded as spent under the token's key,
// so of two concurrent calls with the same token exactly one succeeds. It returns
// auth.ErrUnauthorized for a missing, malformed, unknown-key, badly signed or spent token, and
// auth.ErrUnavailable when the spent-nonce store fails or is full, or the Issuer is closed.
func (i *Issuer) Authenticate(_ context.Context, value string) error {
	raw, err := ParseAuthorization(value)
	if err != nil {
		i.m.refuse(reasonMalformed)
		return auth.ErrUnauthorized
	}
	tok, err := ParseToken(raw)
	if err != nil || tok.ChallengeDigest != i.challengeDigest {
		i.m.refuse(reasonMalformed)
		return auth.ErrUnauthorized
	}
	st := i.st.Load()
	if st.closed {
		i.m.refuse(reasonUnavailable)
		return auth.ErrUnavailable
	}
	k := i.verifyingKey(st, tok.KeyID, i.now())
	if k == nil {
		i.m.refuse(reasonUnknownKey)
		return auth.ErrUnauthorized
	}
	if verifyToken(&k.priv.PublicKey, tok) != nil {
		i.m.refuse(reasonBadSignature)
		return auth.ErrUnauthorized
	}
	fresh, err := k.store.spend(tok.Nonce[:])
	switch {
	case errors.Is(err, errStoreFull):
		i.storeFull(k)
		i.m.refuse(reasonUnavailable)
		return auth.ErrUnavailable
	case err != nil:
		i.cfg.Logger.Error("privacypass: spent-nonce store failed", "err", err)
		i.m.refuse(reasonUnavailable)
		return auth.ErrUnavailable
	case !fresh:
		i.m.refuse(reasonSpent)
		return auth.ErrUnauthorized
	}
	i.m.redeemed.Inc()
	return nil
}

// verifyToken checks the authenticator: RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte
// salt over token_input (RFC 9578 section 6.4).
func verifyToken(pk *rsa.PublicKey, tok *Token) error {
	h := sha512.Sum384(tok.Input())
	return rsa.VerifyPSS(pk, crypto.SHA384, h[:], tok.Authenticator[:],
		&rsa.PSSOptions{SaltLength: saltSize, Hash: crypto.SHA384})
}

// storeFull logs once per key that its spent-nonce store is full. The issuance cap keeps the
// relay's own tokens from filling it, so this means the store and the issued count disagree. No
// token data is logged.
func (i *Issuer) storeFull(k *key) {
	if k.store.logged.CompareAndSwap(false, true) {
		i.cfg.Logger.Error("privacypass: spent-nonce store full; refusing tokens under this key",
			"not_before", k.notBefore.Unix(), "cap", i.cfg.SpentCap)
	}
}

// Challenges returns one Proxy-Authenticate value per published key, newest first:
//
//	PrivateToken challenge="<base64url TokenChallenge>", token-key="<base64url SPKI>"
func (i *Issuer) Challenges() []string {
	return slices.Clone(i.st.Load().challenges)
}
