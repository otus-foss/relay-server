package privacypass

import (
	"encoding/base64"
	"strings"
)

// maxHeaderValue bounds the work spent on one header value. A token header is under 500 bytes.
const maxHeaderValue = 4096

// ParseAuthorization parses a "PrivateToken" credential (RFC 9577 section 2.2.2) from a
// Proxy-Authorization header value and returns the decoded token bytes.
//
// It follows the credentials grammar of RFC 9110 section 11.4: the scheme is matched without
// regard to case, then one or more spaces, then a comma separated list of auth-params whose names
// are matched without regard to case and whose values are a token or a quoted-string. Exactly one
// token parameter is required; unknown parameters are ignored. The token is base64url without
// padding (a 354-byte token never needs padding) and must decode to exactly TokenSize bytes.
func ParseAuthorization(value string) ([]byte, error) {
	if len(value) > maxHeaderValue {
		return nil, errMalformed
	}
	scheme, rest, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(scheme, "PrivateToken") {
		return nil, errMalformed
	}
	params, ok := parseAuthParams(rest)
	if !ok {
		return nil, errMalformed
	}
	var tok string
	found := false
	for _, p := range params {
		if strings.EqualFold(p.name, "token") {
			if found {
				return nil, errMalformed
			}
			tok, found = p.value, true
		}
	}
	if !found || len(tok) != base64.RawURLEncoding.EncodedLen(TokenSize) {
		return nil, errMalformed
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(tok)
	if err != nil || len(raw) != TokenSize {
		return nil, errMalformed
	}
	return raw, nil
}

type authParam struct{ name, value string }

// parseAuthParams parses `#auth-param` after the space that follows the scheme:
//
//	1*SP #( token BWS "=" BWS ( token / quoted-string ) )
//
// Empty list elements are allowed, as RFC 9110 section 5.6.1 asks of recipients. A token68 form
// is not accepted because PrivateToken uses parameters.
func parseAuthParams(s string) ([]authParam, bool) {
	s = strings.TrimLeft(s, " ")
	var out []authParam
	for {
		s = trimOWS(s)
		if s == "" {
			return out, len(out) > 0
		}
		if s[0] == ',' {
			s = s[1:]
			continue
		}
		n := tokenLen(s)
		if n == 0 {
			return nil, false
		}
		name := s[:n]
		s = trimOWS(s[n:])
		if s == "" || s[0] != '=' {
			return nil, false
		}
		s = trimOWS(s[1:])
		var value string
		if s != "" && s[0] == '"' {
			v, rest, ok := parseQuoted(s)
			if !ok {
				return nil, false
			}
			value, s = v, rest
		} else {
			n = tokenLen(s)
			if n == 0 {
				return nil, false
			}
			value, s = s[:n], s[n:]
		}
		out = append(out, authParam{name, value})
		s = trimOWS(s)
		if s == "" {
			return out, true
		}
		if s[0] != ',' {
			return nil, false
		}
		s = s[1:]
	}
}

// parseQuoted parses a quoted-string at the start of s and returns its unescaped content and the
// rest of s.
func parseQuoted(s string) (string, string, bool) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), s[i+1:], true
		case c == '\\':
			i++
			if i == len(s) || !isQuotedPairChar(s[i]) {
				return "", "", false
			}
			b.WriteByte(s[i])
		case isQdText(c):
			b.WriteByte(c)
		default:
			return "", "", false
		}
	}
	return "", "", false
}

func trimOWS(s string) string { return strings.TrimLeft(s, " \t") }

func tokenLen(s string) int {
	for i := 0; i < len(s); i++ {
		if !isTChar(s[i]) {
			return i
		}
	}
	return len(s)
}

func isTChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
func isQdText(c byte) bool {
	return c == '\t' || c == ' ' || c == 0x21 || (0x23 <= c && c <= 0x5b) || (0x5d <= c && c <= 0x7e) || c >= 0x80
}

// quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
func isQuotedPairChar(c byte) bool {
	return c == '\t' || c == ' ' || (0x21 <= c && c <= 0x7e) || c >= 0x80
}

// challengeValue returns one Proxy-Authenticate value for a 407 (RFC 9577 section 2.1.2). Both
// values are base64url with padding, as RFC 9577 requires, and quoted because padding contains
// "=".
func challengeValue(challenge, spkiDER []byte) string {
	return `PrivateToken challenge="` + base64.URLEncoding.EncodeToString(challenge) +
		`", token-key="` + base64.URLEncoding.EncodeToString(spkiDER) + `"`
}
