package privacypass

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestTokenChallenge(t *testing.T) {
	got := TokenChallenge("issuer.example")
	// RFC 9578 A.2 vector 4 has issuer_name and empty context and origin_info; ours repeats the
	// name as origin_info.
	want, _ := hex.DecodeString("0002000e6973737565722e6578616d706c6500000e6973737565722e6578616d706c65")
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
	if len(TokenChallenge(testName)) != 7+2*len(testName) {
		t.Fatal("length")
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"relay.otusfoss.com", "localhost", "relay.example:8443"} {
		if !validName(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", "a b", `a"b`, "a,b", "a/b", strings.Repeat("a", 254), "é"} {
		if validName(n) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestTokenRoundTrip(t *testing.T) {
	tok := &Token{}
	_, _ = rand.Read(tok.Nonce[:])
	_, _ = rand.Read(tok.ChallengeDigest[:])
	_, _ = rand.Read(tok.KeyID[:])
	_, _ = rand.Read(tok.Authenticator[:])
	b := tok.Marshal()
	if len(b) != TokenSize || b[0] != 0 || b[1] != 2 {
		t.Fatalf("encoding %x", b[:2])
	}
	got, err := ParseToken(b)
	if err != nil || *got != *tok {
		t.Fatal("round trip")
	}
	raw, err := ParseAuthorization(tok.AuthorizationValue())
	if err != nil || !bytes.Equal(raw, b) {
		t.Fatal("header round trip")
	}
	for _, bad := range [][]byte{nil, b[:TokenSize-1], append(append([]byte{}, b...), 0), append([]byte{0, 1}, b[2:]...)} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("accepted %d bytes", len(bad))
		}
	}
}

func TestTokenRequestRoundTrip(t *testing.T) {
	r := &TokenRequest{TruncatedKeyID: 0x42}
	_, _ = rand.Read(r.BlindedMsg[:])
	b := r.Marshal()
	got, err := ParseTokenRequest(b)
	if err != nil || *got != *r {
		t.Fatal("round trip")
	}
	if _, err := ParseTokenRequest(append([]byte{0, 1}, b[2:]...)); err == nil {
		t.Fatal("wrong type accepted")
	}
	if _, err := ParseTokenRequest(b[:10]); err == nil {
		t.Fatal("short accepted")
	}

	batch := MarshalBatchRequest([]*TokenRequest{r, r, r})
	reqs, err := ParseBatchRequest(batch, 3)
	if err != nil || len(reqs) != 3 || *reqs[2] != *r {
		t.Fatalf("batch: %v", err)
	}
	if _, err := ParseBatchRequest(batch, 2); !errors.Is(err, errBatchFraming) {
		t.Fatal("over max")
	}
	for _, bad := range [][]byte{nil, {0}, {0, 0}, batch[:len(batch)-1], append(batch, 0), append([]byte{0, 4}, batch[2:]...)} {
		if _, err := ParseBatchRequest(bad, 100); !errors.Is(err, errBatchFraming) {
			t.Errorf("framing %x...: %v", bad[:min(len(bad), 4)], err)
		}
	}
	wrongType := append([]byte(nil), batch...)
	wrongType[2+TokenRequestSize+1] = 3
	if _, err := ParseBatchRequest(wrongType, 100); !errors.Is(err, errBatchRequest) {
		t.Fatalf("wrong type in batch: %v", err)
	}
	if MaxBatchLimit != 253 || 2+MaxBatchLimit*TokenRequestSize > 64<<10 {
		t.Fatal("MaxBatchLimit")
	}
}

func TestSPKI(t *testing.T) {
	k := testKeys()[0]
	der := mustSPKI(t, k)
	if len(der) != 338+4 {
		t.Fatalf("SPKI is %d bytes", len(der))
	}
	pk, err := ParseSPKI(der)
	if err != nil || pk.N.Cmp(k.N) != 0 {
		t.Fatal(err)
	}
	if ik, err := ParseIssuerKey(base64.URLEncoding.EncodeToString(der), 5); err != nil || ik.ID != KeyID(der) || ik.NotBefore != 5 {
		t.Fatal("ParseIssuerKey")
	}
	// rsaEncryption instead of RSASSA-PSS.
	plain, _ := hex.DecodeString("300d06092a864886f70d0101010500")
	bad := bytes.Replace(der, pssAlgorithmID, plain, 1)
	if _, err := ParseSPKI(bad); err == nil {
		t.Fatal("rsaEncryption SPKI accepted")
	}
	// Salt length 32.
	bad = bytes.Replace(der, []byte{0xa2, 0x03, 0x02, 0x01, 0x30}, []byte{0xa2, 0x03, 0x02, 0x01, 0x20}, 1)
	if _, err := ParseSPKI(bad); err == nil {
		t.Fatal("salt 32 accepted")
	}
	if _, err := ParseSPKI(append(der, 0)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := ParseIssuerKey("!!", 0); err == nil {
		t.Fatal("bad base64 accepted")
	}
	small := *k
	small.E = 3
	if _, err := MarshalSPKI(&small.PublicKey); err == nil {
		t.Fatal("e=3 accepted")
	}
}

func TestParseAuthorization(t *testing.T) {
	tok := make([]byte, TokenSize)
	tok[1] = 2
	tok[100] = 0xfb
	enc := b64url(tok)
	good := []string{
		`PrivateToken token="` + enc + `"`,
		`PrivateToken token=` + enc,
		`privatetoken TOKEN=` + enc,
		`PRIVATETOKEN  token = "` + enc + `" `,
		`PrivateToken realm="x", token="` + enc + `"`,
		`PrivateToken token="` + enc + `", foo=bar`,
		`PrivateToken ,token="` + enc + `",,`,
		`PrivateToken token="` + strings.Replace(enc, "A", `\A`, 1) + `"`,
	}
	for _, v := range good {
		got, err := ParseAuthorization(v)
		if err != nil || !bytes.Equal(got, tok) {
			t.Errorf("refused %q: %v", v, err)
		}
	}
	bad := []string{
		"",
		"PrivateToken",
		"PrivateToken ",
		"Bearer " + enc,
		"PrivateTokens token=" + enc,
		"PrivateToken\ttoken=" + enc,
		"PrivateToken " + enc,                // token68
		`PrivateToken token="` + enc,         // unterminated
		`PrivateToken token="` + enc + `" x`, // junk
		`PrivateToken token=` + enc + `, token=` + enc, // duplicate
		`PrivateToken token=` + enc + `=`,              // "=" is not a tchar
		`PrivateToken token="` + enc + `="`,            // padding on an unpadded length
		`PrivateToken token="` + enc[:len(enc)-1] + `"`,
		`PrivateToken token="` + enc + `A"`,
		`PrivateToken token="` + strings.Replace(enc, "A", "+", 1) + `"`, // base64, not base64url
		`PrivateToken foo="bar"`,
		`PrivateToken token=`,
		`PrivateToken =x`,
		`PrivateToken token="a` + "\x01" + `"`,
		`PrivateToken token="\`,
		"PrivateToken token=" + strings.Repeat("A", 5000),
	}
	for _, v := range bad {
		if _, err := ParseAuthorization(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestChallengeValue(t *testing.T) {
	ch := TokenChallenge(testName)
	v := challengeValue(ch, []byte{1, 2, 3, 4})
	// 43-byte challenge: padded with "=="; quoted.
	want := `PrivateToken challenge="` + base64.URLEncoding.EncodeToString(ch) + `", token-key="AQIDBA=="`
	if v != want || !strings.Contains(v, `=="`) {
		t.Fatalf("got %s", v)
	}
	params, ok := parseAuthParams(strings.TrimPrefix(v, "PrivateToken "))
	if !ok || len(params) != 2 || params[0].name != "challenge" {
		t.Fatal("challenge does not parse as auth-params")
	}
}

func FuzzParseAuthorization(f *testing.F) {
	tok := make([]byte, TokenSize)
	tok[1] = 2
	f.Add(`PrivateToken token="` + b64url(tok) + `"`)
	f.Add(`PrivateToken token=` + b64url(tok) + `, a="b\"c"`)
	f.Add(`privatetoken a=b,,token="x"`)
	f.Add("")
	f.Fuzz(func(t *testing.T, v string) {
		raw, err := ParseAuthorization(v)
		if err != nil {
			return
		}
		if len(raw) != TokenSize {
			t.Fatalf("accepted %d bytes", len(raw))
		}
		// Whatever parsed must re-encode to a value that parses to the same bytes.
		again, err := ParseAuthorization(`PrivateToken token="` + b64url(raw) + `"`)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatal("re-encoding differs")
		}
		if tk, err := ParseToken(raw); err == nil && !bytes.Equal(tk.Marshal(), raw) {
			t.Fatal("token round trip")
		}
	})
}

func FuzzParseBatchRequest(f *testing.F) {
	r := &TokenRequest{TruncatedKeyID: 1}
	f.Add(MarshalBatchRequest([]*TokenRequest{r}))
	f.Add(MarshalBatchRequest([]*TokenRequest{r, r}))
	f.Add(r.Marshal())
	f.Add([]byte{0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if req, err := ParseTokenRequest(b); err == nil && !bytes.Equal(req.Marshal(), b) {
			t.Fatal("single round trip")
		}
		reqs, err := ParseBatchRequest(b, 4)
		if err != nil {
			return
		}
		if len(reqs) < 1 || len(reqs) > 4 || !bytes.Equal(MarshalBatchRequest(reqs), b) {
			t.Fatal("batch round trip")
		}
	})
}

func FuzzParseSPKI(f *testing.F) {
	for _, k := range testKeys()[:2] {
		der, err := MarshalSPKI(&k.PublicKey)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
		f.Add(der[:len(der)-1])
	}
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, der []byte) {
		pk, err := ParseSPKI(der)
		if err != nil {
			return
		}
		// Whatever parses is a valid token key in the canonical encoding.
		if checkPublicKey(pk) != nil {
			t.Fatal("parsed a key that is not RSA-2048 with e=65537")
		}
		again, err := MarshalSPKI(pk)
		if err != nil || !bytes.Equal(again, der) {
			t.Fatal("parse is not canonical")
		}
	})
}
