package privacypass

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/privacypass/pptest"
)

const testRemote = "198.51.100.7:40000"

type httpResult struct {
	code int
	hdr  http.Header
	body []byte
}

func (e *testEnv) do(method, path, ctype string, body []byte, hdr map[string]string) httpResult {
	e.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.RemoteAddr = testRemote
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.iss.Handler().ServeHTTP(w, r)
	return httpResult{w.Code, w.Header(), w.Body.Bytes()}
}

// powHeader fetches and solves a challenge over HTTP.
func (e *testEnv) powHeader() map[string]string {
	e.t.Helper()
	res := e.do("GET", PoWPath, "", nil, nil)
	if res.code != 200 || res.hdr.Get("Content-Type") != "application/json" || res.hdr.Get("Cache-Control") != "no-store" {
		e.t.Fatalf("pow challenge: %d %v", res.code, res.hdr)
	}
	var pc PoWChallenge
	if err := json.Unmarshal(res.body, &pc); err != nil {
		e.t.Fatal(err)
	}
	if pc.Bits != e.cfg.PoWBits {
		e.t.Fatalf("bits %d", pc.Bits)
	}
	return map[string]string{PoWHeader: solveHeader(e.t, pc.Challenge, pc.Bits)}
}

func (e *testEnv) requests(n int) ([]*TokenRequest, []*Pending) {
	e.t.Helper()
	ik := e.issuerKey()
	var reqs []*TokenRequest
	var ps []*Pending
	for range n {
		r, p, err := NewTokenRequest(ik, TokenChallenge(e.cfg.PublicName), rand.Reader)
		if err != nil {
			e.t.Fatal(err)
		}
		reqs = append(reqs, r)
		ps = append(ps, p)
	}
	return reqs, ps
}

func TestDirectoryEndpoint(t *testing.T) {
	e := newTestEnv(t, nil)
	res := e.do("GET", DirectoryPath, "", nil, nil)
	if res.code != 200 || res.hdr.Get("Content-Type") != MediaIssuerDirectory || res.hdr.Get("Cache-Control") != "max-age=3600" {
		t.Fatalf("%d %v", res.code, res.hdr)
	}
	var raw map[string]any
	if err := json.Unmarshal(res.body, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["issuer-request-uri"] != "/token-request" || raw["otus-batch-request-uri"] != "/v1/token-batch" ||
		raw["otus-batch-max"] != float64(100) || len(raw) != 4 {
		t.Fatalf("directory %s", res.body)
	}
	keys := raw["token-keys"].([]any)
	k := keys[0].(map[string]any)
	if len(keys) != 1 || k["token-type"] != float64(2) || k["not-before"] != float64(testEpoch.Unix()) || len(k) != 3 {
		t.Fatalf("token-keys %v", keys)
	}
	ik, err := ParseIssuerKey(k["token-key"].(string), 0)
	if err != nil || ik.ID != e.iss.issuingKey(e.iss.st.Load(), e.clock.Now()).id {
		t.Fatal("token-key")
	}
	if got := e.do("POST", DirectoryPath, "", nil, nil); got.code != 405 {
		t.Fatalf("POST directory: %d", got.code)
	}
	if got := e.do("GET", "/nope", "", nil, nil); got.code != 404 {
		t.Fatalf("unknown path: %d", got.code)
	}
}

func TestTokenRequestEndpoint(t *testing.T) {
	e := newTestEnv(t, nil)
	reqs, ps := e.requests(1)
	res := e.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), e.powHeader())
	if res.code != 200 || res.hdr.Get("Content-Type") != MediaTokenResponse || len(res.body) != TokenResponseSize {
		t.Fatalf("%d %v %d", res.code, res.hdr, len(res.body))
	}
	tok, err := ps[0].Finalize(res.body)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.iss.Authenticate(context.Background(), tok.AuthorizationValue()); err != nil {
		t.Fatal(err)
	}
	if e.counter("relay_privacypass_tokens_issued_total") != 1 {
		t.Fatal("issued counter")
	}
}

func TestBatchEndpoint(t *testing.T) {
	e := newTestEnv(t, nil)
	reqs, ps := e.requests(3)
	res := e.do("POST", BatchPath, MediaBatchRequest, MarshalBatchRequest(reqs), e.powHeader())
	if res.code != 200 || res.hdr.Get("Content-Type") != MediaBatchResponse || len(res.body) != 3*TokenResponseSize {
		t.Fatalf("%d %v %d", res.code, res.hdr, len(res.body))
	}
	for i, p := range ps {
		tok, err := p.Finalize(res.body[i*Nk : (i+1)*Nk])
		if err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
		if err := e.iss.Authenticate(context.Background(), tok.AuthorizationValue()); err != nil {
			t.Fatal(err)
		}
	}
	if e.counter("relay_privacypass_tokens_issued_total") != 3 {
		t.Fatal("issued counter")
	}
}

func TestIssuanceErrors(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.BatchMax = 4 })
	reqs, _ := e.requests(2)
	one := reqs[0].Marshal()
	batch := MarshalBatchRequest(reqs)
	k := e.iss.issuingKey(e.iss.st.Load(), e.clock.Now())

	wrongType := append([]byte{0, 1}, one[2:]...)
	wrongKey := append([]byte(nil), one...)
	wrongKey[2] ^= 0xff
	tooBigMsg := append([]byte(nil), one...)
	k.priv.N.FillBytes(tooBigMsg[3:]) // blinded_msg == n
	mixed := MarshalBatchRequest([]*TokenRequest{reqs[0], reqs[1]})
	mixed[2+TokenRequestSize+2] ^= 0xff
	five := MarshalBatchRequest([]*TokenRequest{reqs[0], reqs[0], reqs[0], reqs[0], reqs[0]})

	for _, c := range []struct {
		name, method, path, ctype string
		body                      []byte
		want                      int
	}{
		{"GET token-request", "GET", TokenRequestPath, MediaTokenRequest, nil, 405},
		{"GET batch", "GET", BatchPath, MediaBatchRequest, nil, 405},
		{"POST pow", "POST", PoWPath, "", nil, 405},
		{"no content type", "POST", TokenRequestPath, "", one, 415},
		{"wrong content type", "POST", TokenRequestPath, "application/octet-stream", one, 415},
		{"batch type on single", "POST", TokenRequestPath, MediaBatchRequest, one, 415},
		{"single type on batch", "POST", BatchPath, MediaTokenRequest, batch, 415},
		{"bad content type", "POST", TokenRequestPath, "a/b; =", one, 415},
		{"short", "POST", TokenRequestPath, MediaTokenRequest, one[:100], 422},
		{"empty", "POST", TokenRequestPath, MediaTokenRequest, nil, 422},
		{"long", "POST", TokenRequestPath, MediaTokenRequest, append(one, 0), 422},
		{"twice", "POST", TokenRequestPath, MediaTokenRequest, append(one, one...), 422},
		{"at the body limit", "POST", TokenRequestPath, MediaTokenRequest, make([]byte, maxTokenRequestBody), 422},
		{"over the body limit", "POST", TokenRequestPath, MediaTokenRequest, make([]byte, maxTokenRequestBody+1), 413},
		{"huge", "POST", TokenRequestPath, MediaTokenRequest, make([]byte, 70000), 413},
		{"wrong token type", "POST", TokenRequestPath, MediaTokenRequest, wrongType, 422},
		{"unknown key id", "POST", TokenRequestPath, MediaTokenRequest, wrongKey, 422},
		{"blinded_msg not below n", "POST", TokenRequestPath, MediaTokenRequest, tooBigMsg, 422},
		{"batch count 0", "POST", BatchPath, MediaBatchRequest, []byte{0, 0}, 400},
		{"batch over max", "POST", BatchPath, MediaBatchRequest, five, 413},
		{"batch count over max", "POST", BatchPath, MediaBatchRequest, append([]byte{0, 5}, batch[2:]...), 400},
		{"batch short", "POST", BatchPath, MediaBatchRequest, batch[:len(batch)-1], 400},
		{"batch mixed keys", "POST", BatchPath, MediaBatchRequest, mixed, 422},
		{"batch wrong type", "POST", BatchPath, MediaBatchRequest, append([]byte{0, 1}, wrongType...), 422},
	} {
		res := e.do(c.method, c.path, c.ctype, c.body, e.powHeader())
		if res.code != c.want {
			t.Errorf("%s: %d, want %d", c.name, res.code, c.want)
		}
		if res.code != 405 && len(res.body) != 0 {
			t.Errorf("%s: body %q", c.name, res.body)
		}
	}
	if e.counter("relay_privacypass_tokens_issued_total") != 0 {
		t.Fatal("issued on error")
	}
	// Media type parameters and case are allowed.
	if res := e.do("POST", TokenRequestPath, "Application/Private-Token-Request; x=y", one, e.powHeader()); res.code != 200 {
		t.Fatalf("media type with parameters: %d", res.code)
	}
}

func TestIssuancePoW(t *testing.T) {
	e := newTestEnv(t, nil)
	reqs, _ := e.requests(1)
	body := reqs[0].Marshal()
	post := func(hdr map[string]string) int {
		return e.do("POST", TokenRequestPath, MediaTokenRequest, body, hdr).code
	}
	if code := post(nil); code != 403 {
		t.Fatalf("missing PoW: %d", code)
	}
	if code := post(map[string]string{PoWHeader: "x.y"}); code != 403 {
		t.Fatalf("bad PoW: %d", code)
	}
	h := e.powHeader()
	if code := post(h); code != 200 {
		t.Fatalf("good PoW: %d", code)
	}
	if code := post(h); code != 403 {
		t.Fatalf("reused PoW: %d", code)
	}
	// Two PoW headers.
	r := httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(body))
	r.RemoteAddr = testRemote
	r.Header.Set("Content-Type", MediaTokenRequest)
	r.Header.Add(PoWHeader, e.powHeader()[PoWHeader])
	r.Header.Add(PoWHeader, e.powHeader()[PoWHeader])
	w := httptest.NewRecorder()
	e.iss.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("two PoW headers: %d", w.Code)
	}
	// Expired.
	h = e.powHeader()
	e.clock.Add(PoWLifetime)
	if code := post(h); code != 403 {
		t.Fatalf("expired PoW: %d", code)
	}
	if e.refused(reasonPoW) != 5 {
		t.Fatalf("pow refusals %d", e.refused(reasonPoW))
	}

	// Bits 0: no header needed, and any header is ignored.
	off := newTestEnv(t, func(c *Config) { c.PoWBits = 0 })
	reqs, _ = off.requests(1)
	if res := off.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), nil); res.code != 200 {
		t.Fatalf("PoW off: %d", res.code)
	}
	if res := off.do("GET", PoWPath, "", nil, nil); res.code != 200 || !strings.Contains(string(res.body), `"bits":0`) {
		t.Fatalf("PoW off challenge: %d %s", res.code, res.body)
	}
}

func TestIssuanceLimit(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.IssuancePerDay = 5; c.BatchMax = 4 })
	reqs, _ := e.requests(4)
	batch := MarshalBatchRequest(reqs)
	if res := e.do("POST", BatchPath, MediaBatchRequest, batch, e.powHeader()); res.code != 200 {
		t.Fatalf("first batch: %d", res.code)
	}
	res := e.do("POST", BatchPath, MediaBatchRequest, batch, e.powHeader())
	if res.code != 429 {
		t.Fatalf("over limit: %d", res.code)
	}
	retry, err := strconv.Atoi(res.hdr.Get("Retry-After"))
	if err != nil || retry != 24*3600 {
		t.Fatalf("Retry-After %q", res.hdr.Get("Retry-After"))
	}
	// One more fits.
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), e.powHeader()); res.code != 200 {
		t.Fatalf("fifth token: %d", res.code)
	}
	// Another client has its own budget.
	r := httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(reqs[0].Marshal()))
	r.RemoteAddr = "[2001:db8::1]:5"
	r.Header.Set("Content-Type", MediaTokenRequest)
	r.Header.Set(PoWHeader, e.powHeader()[PoWHeader])
	w := httptest.NewRecorder()
	e.iss.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("other client: %d", w.Code)
	}
	// A day later the budget is back.
	e.clock.Add(25 * time.Hour)
	if res := e.do("POST", BatchPath, MediaBatchRequest, batch, e.powHeader()); res.code != 200 {
		t.Fatalf("next day: %d", res.code)
	}
	// No client address.
	r = httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(reqs[0].Marshal()))
	r.RemoteAddr = "pipe"
	r.Header.Set("Content-Type", MediaTokenRequest)
	w = httptest.NewRecorder()
	e.iss.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("no address: %d", w.Code)
	}
}

// A client over its limit is refused before its proof of work is checked: the challenge is not
// marked used and stays valid.
func TestIssuanceLimitBeforePoW(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.IssuancePerDay = 1 })
	reqs, _ := e.requests(1)
	body := reqs[0].Marshal()
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, body, e.powHeader()); res.code != 200 {
		t.Fatal(res.code)
	}
	hdr := e.powHeader()
	used := func() int {
		e.iss.pow.mu.Lock()
		defer e.iss.pow.mu.Unlock()
		return len(e.iss.pow.used)
	}
	before := used()
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, body, hdr); res.code != 429 || res.hdr.Get("Retry-After") == "" {
		t.Fatalf("over limit: %d", res.code)
	}
	if used() != before {
		t.Fatal("over-limit request used its challenge")
	}
	// Bad work from an over-limit client is a 429 too: work is never looked at.
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, body, nil); res.code != 429 {
		t.Fatalf("over limit without work: %d", res.code)
	}
	// The challenge is still good for another client.
	r := httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(body))
	r.RemoteAddr = "203.0.113.9:1"
	r.Header.Set("Content-Type", MediaTokenRequest)
	r.Header.Set(PoWHeader, hdr[PoWHeader])
	w := httptest.NewRecorder()
	e.iss.Handler().ServeHTTP(w, r)
	if w.Code != 200 || used() != before+1 {
		t.Fatalf("unused challenge: %d", w.Code)
	}
}

func TestIssuanceTablesFull(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.LimitTableSize = 1; c.PoWUsedSize = 1 })
	reqs, _ := e.requests(1)
	body := reqs[0].Marshal()
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, body, e.powHeader()); res.code != 200 {
		t.Fatal(res.code)
	}
	// The used-challenge table is full.
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, body, e.powHeader()); res.code != 503 || res.hdr.Get("Retry-After") == "" {
		t.Fatalf("PoW table full: %d", res.code)
	}
	// The limit table is full.
	off := newTestEnv(t, func(c *Config) { c.LimitTableSize = 1; c.PoWBits = 0 })
	reqs, _ = off.requests(1)
	if res := off.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), nil); res.code != 200 {
		t.Fatal(res.code)
	}
	r := httptest.NewRequest("POST", TokenRequestPath, bytes.NewReader(reqs[0].Marshal()))
	r.RemoteAddr = "203.0.113.9:1"
	r.Header.Set("Content-Type", MediaTokenRequest)
	w := httptest.NewRecorder()
	off.iss.Handler().ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("limit table full: %d", w.Code)
	}
}

// A key issues at most SpentCap tokens, so the relay's own tokens can never fill its store: every
// issued token redeems, and issuance answers 503 with Retry-After once the cap is reached.
func TestIssuanceKeyExhausted(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.SpentCap = 3; c.PoWBits = 0; c.BatchMax = 4 })
	var toks []*Token
	issue := func(n, want int) {
		t.Helper()
		reqs, ps := e.requests(n)
		res := e.do("POST", BatchPath, MediaBatchRequest, MarshalBatchRequest(reqs), nil)
		if res.code != want {
			t.Fatalf("batch of %d: %d, want %d", n, res.code, want)
		}
		if want != 200 {
			return
		}
		for j, p := range ps {
			tok, err := p.Finalize(res.body[j*Nk : (j+1)*Nk])
			if err != nil {
				t.Fatal(err)
			}
			toks = append(toks, tok)
		}
	}
	issue(2, 200)
	issue(2, 503) // would pass the cap; counts nothing
	issue(1, 200)
	e.clock.Add(time.Hour)
	reqs, _ := e.requests(1)
	res := e.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), nil)
	if res.code != 503 || res.hdr.Get("Retry-After") != retryAfter(DefaultRotation-time.Hour) {
		t.Fatalf("exhausted: %d, Retry-After %q", res.code, res.hdr.Get("Retry-After"))
	}
	if e.refused(reasonExhausted) != 2 {
		t.Fatalf("refused %d", e.refused(reasonExhausted))
	}
	// The count survives a restart.
	e.reopen()
	issue(1, 503)
	for _, tok := range toks {
		if err := e.iss.Authenticate(context.Background(), tok.AuthorizationValue()); err != nil {
			t.Fatalf("issued token refused: %v", err)
		}
	}
	// The next key issues again.
	e.clock.Set(testEpoch.Add(DefaultRotation))
	issue(1, 200)
}

func TestNoIssuingKey(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.PoWBits = 0 })
	reqs, _ := e.requests(1)
	_ = e.iss.Close()
	if res := e.do("POST", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), nil); res.code != 503 || res.hdr.Get("Retry-After") != "60" {
		t.Fatalf("closed: %d, Retry-After %q", res.code, res.hdr.Get("Retry-After"))
	}
	// A closed relay must not hand out an empty directory that clients cache for an hour.
	if res := e.do("GET", DirectoryPath, "", nil, nil); res.code != 503 || res.hdr.Get("Retry-After") != "60" ||
		res.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("closed directory: %d %v", res.code, res.hdr)
	}
}

// A body without Content-Length (chunked) is limited while it is read.
func TestIssuanceChunkedBody(t *testing.T) {
	e := newTestEnv(t, func(c *Config) { c.BatchMax = 2 })
	reqs, _ := e.requests(1)
	for _, c := range []struct {
		name, path, ctype string
		body              []byte
		want              int
	}{
		{"token-request at size", TokenRequestPath, MediaTokenRequest, reqs[0].Marshal(), 200},
		{"token-request wrong size", TokenRequestPath, MediaTokenRequest, make([]byte, 300), 422},
		{"token-request over limit", TokenRequestPath, MediaTokenRequest, make([]byte, maxTokenRequestBody+1), 413},
		{"batch over limit", BatchPath, MediaBatchRequest, make([]byte, 2+2*TokenRequestSize+1), 413},
	} {
		r := httptest.NewRequest("POST", c.path, struct{ io.Reader }{bytes.NewReader(c.body)})
		r.ContentLength = -1
		r.RemoteAddr = testRemote
		r.Header.Set("Content-Type", c.ctype)
		r.Header.Set(PoWHeader, e.powHeader()[PoWHeader])
		w := httptest.NewRecorder()
		e.iss.Handler().ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
	if e.iss.Handler() != e.iss.Handler() {
		t.Fatal("Handler builds a new mux per call")
	}
}

func TestRetryAfter(t *testing.T) {
	if retryAfter(0) != "1" || retryAfter(1500*time.Millisecond) != "2" || retryAfter(time.Hour) != "3600" {
		t.Fatal("retryAfter")
	}
}

func FuzzIssuanceBody(f *testing.F) {
	f.Add([]byte{0, 1}, true)
	f.Add(MarshalBatchRequest([]*TokenRequest{{TruncatedKeyID: 1}}), true)
	f.Add((&TokenRequest{}).Marshal(), false)
	e := newFuzzEnv(f)
	f.Fuzz(func(t *testing.T, body []byte, isBatch bool) {
		path, ctype := TokenRequestPath, MediaTokenRequest
		if isBatch {
			path, ctype = BatchPath, MediaBatchRequest
		}
		r := httptest.NewRequest("POST", path, bytes.NewReader(body))
		r.RemoteAddr = testRemote
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		e.Handler().ServeHTTP(w, r)
		switch w.Code {
		case 200:
			n := 1
			if isBatch {
				n = int(binary.BigEndian.Uint16(body))
			}
			if w.Body.Len() != n*Nk {
				t.Fatalf("response of %d bytes for %d requests", w.Body.Len(), n)
			}
		case 400, 413, 422:
		default:
			t.Fatalf("status %d", w.Code)
		}
	})
}

// newFuzzEnv makes an Issuer for a fuzz target, with proof of work and limits off.
func newFuzzEnv(f *testing.F) *Issuer {
	pool := &pptest.Generator{}
	iss, err := New(Config{
		PublicName:  testName,
		KeyDir:      f.TempDir(),
		BatchMax:    4,
		Now:         func() time.Time { return testEpoch },
		GenerateKey: pool.Generate,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = iss.Close() })
	return iss
}
