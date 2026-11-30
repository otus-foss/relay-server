package privacypass

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/otus-foss/relay-server/internal/clientkey"
)

// Handler returns the issuer's HTTP handler:
//
//	GET  /.well-known/private-token-issuer-directory
//	POST /token-request
//	POST /v1/token-batch
//	GET  /v1/pow-challenge
//
// Other paths answer 404 and other methods 405. Clients are counted by r.RemoteAddr. After Close
// the directory and issuance answer 503. Every call returns the same handler.
func (i *Issuer) Handler() http.Handler { return i.handler }

func (i *Issuer) newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+DirectoryPath, i.serveDirectory)
	mux.HandleFunc("POST "+TokenRequestPath, i.serveTokenRequest)
	mux.HandleFunc("POST "+BatchPath, i.serveBatch)
	mux.HandleFunc("GET "+PoWPath, i.servePoWChallenge)
	return mux
}

func (i *Issuer) serveDirectory(w http.ResponseWriter, _ *http.Request) {
	st := i.st.Load()
	if st.closed {
		// An empty directory would be cached for an hour.
		i.unavailable(w, time.Minute, reasonBusy)
		return
	}
	h := w.Header()
	h.Set("Content-Type", MediaIssuerDirectory)
	h.Set("Cache-Control", "max-age=3600")
	_, _ = w.Write(st.directory)
}

// PoWChallenge is the JSON body of GET /v1/pow-challenge.
type PoWChallenge struct {
	Challenge string `json:"challenge"`
	Bits      int    `json:"bits"`
}

func (i *Issuer) servePoWChallenge(w http.ResponseWriter, _ *http.Request) {
	b, err := json.Marshal(PoWChallenge{Challenge: i.pow.challenge(i.now()), Bits: i.cfg.PoWBits})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(append(b, '\n'))
}

// maxTokenRequestBody is the body limit of POST /token-request. It is well above
// TokenRequestSize, so that a body of the wrong size is read and answered 422 (RFC 9578 section
// 6.2); only a body over this limit is 413.
const maxTokenRequestBody = 4096

func (i *Issuer) serveTokenRequest(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(w, r, MediaTokenRequest, maxTokenRequestBody)
	if status != 0 {
		i.fail(w, status, reasonBadRequest)
		return
	}
	req, err := ParseTokenRequest(body)
	if err != nil {
		// Wrong size or token type: 422 (RFC 9578 section 6.2).
		i.fail(w, http.StatusUnprocessableEntity, reasonBadRequest)
		return
	}
	sigs, ok := i.issue(w, r, []*TokenRequest{req})
	if !ok {
		return
	}
	w.Header().Set("Content-Type", MediaTokenResponse)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(sigs)
}

func (i *Issuer) serveBatch(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(w, r, MediaBatchRequest, 2+i.cfg.BatchMax*TokenRequestSize)
	if status != 0 {
		i.fail(w, status, reasonBadRequest)
		return
	}
	reqs, err := ParseBatchRequest(body, i.cfg.BatchMax)
	switch {
	case errors.Is(err, errBatchRequest):
		i.fail(w, http.StatusUnprocessableEntity, reasonBadRequest)
		return
	case err != nil:
		i.fail(w, http.StatusBadRequest, reasonBadRequest)
		return
	}
	sigs, ok := i.issue(w, r, reqs)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", MediaBatchResponse)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(sigs)
}

// readBody checks the content type and reads at most limit bytes. It returns a status code
// other than 0 on failure.
func readBody(w http.ResponseWriter, r *http.Request, mediaType string, limit int) ([]byte, int) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mt, mediaType) {
		return nil, http.StatusUnsupportedMediaType
	}
	if r.ContentLength > int64(limit) {
		return nil, http.StatusRequestEntityTooLarge
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, http.StatusRequestEntityTooLarge
		}
		return nil, http.StatusBadRequest
	}
	return body, 0
}

// issue runs the checks that follow parsing, cheapest first (key, key cap, issuance limit without
// counting, proof of work, issuance limit counting, key cap counting), and signs. A client over
// its limit is refused before its proof of work is checked, so its solved challenge stays unused
// and it cannot fill the used-challenge table. It writes the error response itself and returns
// false on failure.
func (i *Issuer) issue(w http.ResponseWriter, r *http.Request, reqs []*TokenRequest) ([]byte, bool) {
	now := i.now()
	k := i.issuingKey(i.st.Load(), now)
	if k == nil {
		i.unavailable(w, time.Minute, reasonBusy)
		return nil, false
	}
	for _, req := range reqs {
		// Only the issuing key signs; every request in a batch must name it (RFC 9578 section
		// 6.2: 422). A blinded message must be less than the modulus.
		if req.TruncatedKeyID != k.truncatedID() || !lessThan(req.BlindedMsg[:], k.priv.N) {
			i.fail(w, http.StatusUnprocessableEntity, reasonBadRequest)
			return nil, false
		}
	}
	if k.store.exhaustedFor(len(reqs)) {
		i.keyExhausted(w, k, now)
		return nil, false
	}
	addr, ok := clientkey.AddrOf(r.RemoteAddr)
	if !ok {
		i.fail(w, http.StatusBadRequest, reasonBadRequest)
		return nil, false
	}
	var ck clientkey.Key
	if i.limit != nil {
		ck = i.keyer.Key(addr)
		if allowed, retry := i.limit.check(ck, len(reqs), now); !allowed {
			w.Header().Set("Retry-After", retryAfter(retry))
			i.fail(w, http.StatusTooManyRequests, reasonLimit)
			return nil, false
		}
	}
	if i.cfg.PoWBits > 0 {
		vals := r.Header.Values(PoWHeader)
		if len(vals) != 1 {
			i.fail(w, http.StatusForbidden, reasonPoW)
			return nil, false
		}
		switch err := i.pow.verify(vals[0], now); {
		case errors.Is(err, errPoWBusy):
			i.unavailable(w, time.Minute, reasonBusy)
			return nil, false
		case err != nil:
			i.fail(w, http.StatusForbidden, reasonPoW)
			return nil, false
		}
	}
	if i.limit != nil {
		allowed, retry, err := i.limit.take(ck, len(reqs), now)
		if err != nil {
			i.unavailable(w, time.Minute, reasonBusy)
			return nil, false
		}
		if !allowed {
			w.Header().Set("Retry-After", retryAfter(retry))
			i.fail(w, http.StatusTooManyRequests, reasonLimit)
			return nil, false
		}
	}
	// Count the tokens against the key's cap, durably, before signing them.
	switch err := k.store.reserveIssue(len(reqs)); {
	case errors.Is(err, errKeyExhausted):
		i.keyExhausted(w, k, now)
		return nil, false
	case err != nil:
		i.cfg.Logger.Error("privacypass: spent-nonce store failed", "err", err)
		i.unavailable(w, time.Minute, reasonBusy)
		return nil, false
	}
	out := make([]byte, 0, len(reqs)*TokenResponseSize)
	for _, req := range reqs {
		sig, err := k.signer.BlindSign(req.BlindedMsg[:])
		if err != nil || len(sig) != TokenResponseSize {
			i.cfg.Logger.Error("privacypass: blind signing failed")
			i.fail(w, http.StatusInternalServerError, reasonBusy)
			return nil, false
		}
		out = append(out, sig...)
	}
	i.m.issued.Add(uint64(len(reqs)))
	return out, true
}

// keyExhausted answers 503 when the issuing key has issued its cap of tokens. Retry-After is the
// end of the key's issuing period, when the next key takes over.
func (i *Issuer) keyExhausted(w http.ResponseWriter, k *key, now time.Time) {
	if k.store.exhausted.CompareAndSwap(false, true) {
		i.cfg.Logger.Error("privacypass: issuing key reached its token cap; refusing issuance until the next key",
			"not_before", k.notBefore.Unix(), "cap", i.cfg.SpentCap)
	}
	i.unavailable(w, k.notBefore.Add(i.cfg.Rotation).Sub(now), reasonExhausted)
}

// unavailable answers 503 with Retry-After.
func (i *Issuer) unavailable(w http.ResponseWriter, retry time.Duration, reason string) {
	w.Header().Set("Retry-After", retryAfter(retry))
	i.fail(w, http.StatusServiceUnavailable, reason)
}

func retryAfter(d time.Duration) string {
	s := int64(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return strconv.FormatInt(s, 10)
}

func (i *Issuer) fail(w http.ResponseWriter, status int, reason string) {
	i.m.refuse(reason)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}
