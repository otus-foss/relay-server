package privacypass

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// The RFC test vectors are transcribed from the RFC texts in testdata into JSON files.
// TestRFCTranscription checks the JSON files against the texts; -update-rfc rewrites them.
var updateRFC = flag.Bool("update-rfc", false, "rewrite the RFC test vector JSON files from the RFC texts")

type rfcVectorFile struct {
	Source  string              `json:"source"`
	Vectors []map[string]string `json:"vectors"`
}

var (
	rfcField = regexp.MustCompile(`^\s*([A-Za-z_]+)\s*[:=]\s*([0-9a-f]*)\s*$`)
	rfcHex   = regexp.MustCompile(`^\s*[0-9a-f]+\s*$`)
	rfcPage  = regexp.MustCompile(`^(RFC 9\d{3}\s|[A-Z][a-z]+, et al\.\s|\f)`)
)

// extractRFCVectors reads "name = hex" and "name: hex" fields (with hex continuation lines and
// page breaks) between the lines matching start and end. "// Test vector" lines and repeated
// field names start a new vector.
func extractRFCVectors(t *testing.T, path, start, end string) []map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []map[string]string
	var cur map[string]string
	field := ""
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !in {
			in = strings.HasPrefix(line, start)
			continue
		}
		if strings.HasPrefix(line, end) {
			break
		}
		switch {
		case strings.TrimSpace(line) == "" || rfcPage.MatchString(line):
			continue
		case strings.Contains(line, "// Test vector"):
			cur, field = nil, ""
		case rfcField.MatchString(line):
			m := rfcField.FindStringSubmatch(line)
			if cur == nil || cur[m[1]] != "" || hasKey(cur, m[1]) {
				cur = map[string]string{}
				out = append(out, cur)
			}
			field = m[1]
			cur[field] = m[2]
		case field != "" && rfcHex.MatchString(line):
			cur[field] += strings.TrimSpace(line)
		default:
			field = ""
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

func rfcVectors(t *testing.T, jsonPath, rfcPath, start, end string) []map[string]string {
	t.Helper()
	got := extractRFCVectors(t, rfcPath, start, end)
	if *updateRFC {
		b, err := json.MarshalIndent(rfcVectorFile{Source: rfcPath + ", " + start, Vectors: got}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jsonPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var file rfcVectorFile
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(file.Vectors, got) {
		t.Fatalf("%s does not match %s; run go test -run TestRFC -update-rfc", jsonPath, rfcPath)
	}
	return file.Vectors
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRFC9578BlindRSAVectors runs RFC 9578 Appendix A.2 (token type 0x0002) through the issuer
// and client code.
func TestRFC9578BlindRSAVectors(t *testing.T) {
	vs := rfcVectors(t, "testdata/rfc9578-a2-vectors.json", "testdata/rfc9578.txt",
		"A.2.  Issuance Protocol 2 - Blind RSA (2048-bit)", "Acknowledgements")
	if len(vs) != 5 {
		t.Fatalf("got %d vectors, want 5", len(vs))
	}
	for n, v := range vs {
		block, _ := pem.Decode(unhex(t, v["skI"]))
		if block == nil {
			t.Fatal("skI is not PEM")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		k, err := newKey(parsed.(*rsa.PrivateKey), testEpoch, "")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(k.spki, unhex(t, v["pkI"])) {
			t.Fatalf("vector %d: SPKI\ngot  %x\nwant %s", n, k.spki, v["pkI"])
		}
		ik, err := ParseIssuerKey(b64url(unhex(t, v["pkI"])), 0)
		if err != nil {
			t.Fatal(err)
		}
		challenge := unhex(t, v["token_challenge"])
		random := bytes.NewReader(concat(unhex(t, v["nonce"]), unhex(t, v["salt"]), unhex(t, v["blind"])))
		req, pending, err := NewTokenRequest(ik, challenge, random)
		if err != nil {
			t.Fatal(err)
		}
		if got := req.Marshal(); !bytes.Equal(got, unhex(t, v["token_request"])) {
			t.Fatalf("vector %d: token_request\ngot  %x\nwant %s", n, got, v["token_request"])
		}
		parsedReq, err := ParseTokenRequest(unhex(t, v["token_request"]))
		if err != nil || *parsedReq != *req {
			t.Fatalf("vector %d: parse token_request: %v", n, err)
		}
		sig, err := k.signer.BlindSign(req.BlindedMsg[:])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig, unhex(t, v["token_response"])) {
			t.Fatalf("vector %d: token_response\ngot  %x\nwant %s", n, sig, v["token_response"])
		}
		tok, err := pending.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		if got := tok.Marshal(); !bytes.Equal(got, unhex(t, v["token"])) {
			t.Fatalf("vector %d: token\ngot  %x\nwant %s", n, got, v["token"])
		}
		parsedTok, err := ParseToken(unhex(t, v["token"]))
		if err != nil {
			t.Fatal(err)
		}
		if parsedTok.ChallengeDigest != sha256.Sum256(challenge) || parsedTok.KeyID != k.id {
			t.Fatalf("vector %d: token fields", n)
		}
		if err := verifyToken(&k.priv.PublicKey, parsedTok); err != nil {
			t.Fatalf("vector %d: verify: %v", n, err)
		}
		parsedTok.Authenticator[7] ^= 1
		if verifyToken(&k.priv.PublicKey, parsedTok) == nil {
			t.Fatalf("vector %d: verified a changed token", n)
		}
	}
}

// TestRFC9474DeterministicVector runs RFC 9474 Appendix A.3 (RSABSSA-SHA384-PSS-Deterministic)
// through circl, as the issuer and client use it.
func TestRFC9474DeterministicVector(t *testing.T) {
	vs := rfcVectors(t, "testdata/rfc9474-a3-vectors.json", "testdata/rfc9474.txt",
		"A.3.  RSABSSA-SHA384-PSS-Deterministic Test Vector", "A.4.  ")
	if len(vs) != 1 {
		t.Fatalf("got %d vectors, want 1", len(vs))
	}
	v := vs[0]
	if v["msg_prefix"] != "" || v["prepared_msg"] != v["msg"] {
		t.Fatal("deterministic variant has no prefix")
	}
	num := func(name string) *big.Int { return new(big.Int).SetBytes(unhex(t, v[name])) }
	sk := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: num("n"), E: int(num("e").Int64())},
		D:         num("d"),
		Primes:    []*big.Int{num("p"), num("q")},
	}
	sk.Precompute()
	if err := sk.Validate(); err != nil {
		t.Fatal(err)
	}
	r := new(big.Int).ModInverse(num("inv"), sk.N)
	// This vector uses a 4096-bit key.
	size := (sk.N.BitLen() + 7) / 8
	rb := make([]byte, size)
	r.FillBytes(rb)
	c, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, &sk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := c.Prepare(bytes.NewReader(nil), unhex(t, v["msg"]))
	if err != nil || !bytes.Equal(prepared, unhex(t, v["prepared_msg"])) {
		t.Fatalf("prepare: %v", err)
	}
	blinded, state, err := c.Blind(bytes.NewReader(concat(unhex(t, v["salt"]), rb)), prepared)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blinded, unhex(t, v["blinded_msg"])) {
		t.Fatalf("blinded_msg\ngot  %x\nwant %s", blinded, v["blinded_msg"])
	}
	blindSig, err := blindrsa.NewSigner(sk).BlindSign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blindSig, unhex(t, v["blind_sig"])) {
		t.Fatalf("blind_sig\ngot  %x\nwant %s", blindSig, v["blind_sig"])
	}
	sig, err := c.Finalize(state, blindSig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, unhex(t, v["sig"])) {
		t.Fatalf("sig\ngot  %x\nwant %s", sig, v["sig"])
	}
	h := sha512.Sum384(unhex(t, v["msg"]))
	if err := rsa.VerifyPSS(&sk.PublicKey, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: saltSize}); err != nil {
		t.Fatal(err)
	}
	// The encoded message is the signature raised to e.
	em := new(big.Int).Exp(new(big.Int).SetBytes(sig), big.NewInt(int64(sk.E)), sk.N)
	if !bytes.Equal(em.FillBytes(make([]byte, size)), unhex(t, v["encoded_msg"])) {
		t.Fatal("encoded_msg")
	}
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
