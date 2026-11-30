package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errResponseTooLarge = errors.New("proxy: response too large")

// serveHTTP hands one plain HTTP request to the configured handler and closes the connection.
func (s *Server) serveHTTP(c net.Conn, r io.Reader, req *Request) {
	s.m.httpRequests.Inc()
	if s.cfg.Handler == nil || !strings.HasPrefix(req.Target, "/") {
		s.refuse(c, reasonBadRequest, http.StatusBadRequest)
		return
	}
	u, err := url.ParseRequestURI(req.Target)
	if err != nil {
		s.refuse(c, reasonBadRequest, http.StatusBadRequest)
		return
	}
	n := req.ContentLength
	if n < 0 {
		switch req.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			s.refuse(c, reasonHTTP, http.StatusLengthRequired)
			return
		}
		n = 0
	}
	if n > s.cfg.MaxBodyBytes {
		s.refuse(c, reasonHTTP, http.StatusRequestEntityTooLarge)
		return
	}
	if expect := req.Header.Get("Expect"); expect != "" {
		if !strings.EqualFold(expect, "100-continue") {
			s.refuse(c, reasonHTTP, http.StatusExpectationFailed)
			return
		}
		if n > 0 {
			_ = c.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
			if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return
			}
		}
	}
	// The read deadline set for the head still runs: the body must arrive in the same window.
	// Content-Length is the client's claim, so memory grows only with the bytes that arrive.
	body, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil || int64(len(body)) != n {
		s.m.headFailures.Inc()
		return
	}

	hr := &http.Request{
		Method:        req.Method,
		URL:           u,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        req.Header,
		Host:          req.Host,
		ContentLength: n,
		Body:          http.NoBody,
		RemoteAddr:    c.RemoteAddr().String(),
		RequestURI:    req.Target,
		Close:         true,
	}
	if n > 0 {
		hr.Body = io.NopCloser(bytes.NewReader(body))
	}
	if tc, ok := c.(*tls.Conn); ok {
		state := tc.ConnectionState()
		hr.TLS = &state
	}
	hr = hr.WithContext(s.ctx)

	w := &responseWriter{header: http.Header{}, max: s.cfg.MaxResponseBytes}
	s.cfg.Handler.ServeHTTP(w, hr)
	s.writeAndLinger(c, w.bytes(req.Method == http.MethodHead, time.Now()))
}

// responseWriter buffers a handler's response so it can be sent with a Content-Length.
type responseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	max      int
	tooLarge bool
}

func (w *responseWriter) Header() http.Header { return w.header }

func (w *responseWriter) WriteHeader(code int) {
	if w.status != 0 || (code >= 100 && code < 200) {
		// Repeated calls are ignored, as in net/http. 1xx responses are not supported.
		return
	}
	if code < 100 || code > 999 {
		code = http.StatusInternalServerError
	}
	w.status = code
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.tooLarge || w.body.Len()+len(p) > w.max {
		w.tooLarge = true
		return 0, errResponseTooLarge
	}
	return w.body.Write(p)
}

// bytes returns the full HTTP/1.1 response.
func (w *responseWriter) bytes(head bool, now time.Time) []byte {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	h := http.Header{}
	body := w.body.Bytes()
	if w.tooLarge {
		status, body = http.StatusInternalServerError, nil
	} else {
		// Sorted, so values of keys that differ only in case come out in a stable order.
		for _, k := range slices.Sorted(maps.Keys(w.header)) {
			vs := w.header[k]
			if isToken(k) {
				// Keys set directly on the map may differ only in case: keep every value.
				ck := http.CanonicalHeaderKey(k)
				h[ck] = append(h[ck], vs...)
			}
		}
	}
	for _, k := range []string{"Content-Length", "Transfer-Encoding", "Connection", "Trailer", "Keep-Alive", "Upgrade"} {
		h.Del(k)
	}
	bodyAllowed := status != http.StatusNoContent && status != http.StatusNotModified
	if !bodyAllowed {
		body = nil
	} else {
		if len(body) > 0 && h.Get("Content-Type") == "" {
			h.Set("Content-Type", http.DetectContentType(body))
		}
		h.Set("Content-Length", strconv.Itoa(len(body)))
	}
	h.Set("Connection", "close")
	if h.Get("Date") == "" {
		h.Set("Date", now.UTC().Format(http.TimeFormat))
	}

	var b bytes.Buffer
	b.WriteString("HTTP/1.1 ")
	b.WriteString(strconv.Itoa(status))
	b.WriteByte(' ')
	b.WriteString(http.StatusText(status))
	b.WriteString("\r\n")
	// Header.Write turns CR and LF in values into spaces.
	_ = h.Write(&b)
	b.WriteString("\r\n")
	if !head {
		b.Write(body)
	}
	return b.Bytes()
}
