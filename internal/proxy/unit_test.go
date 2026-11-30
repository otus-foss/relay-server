package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otus-foss/relay-server/internal/auth"
	"github.com/otus-foss/relay-server/internal/metrics"
)

// pipeListener hands out in-memory connections, after first failing Accept once.
type pipeListener struct {
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
	failed bool
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, errors.New("accept4: too many open files")
	}
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *pipeListener) dial() net.Conn {
	client, server := net.Pipe()
	l.conns <- server
	return client
}

func TestServeOverPipes(t *testing.T) {
	var logs syncBuffer
	srv, err := New(Config{
		Auth:    auth.None{},
		Dialer:  dialFunc(func(context.Context, string) (net.Conn, error) { a, _ := net.Pipe(); return a, nil }),
		Metrics: metrics.NewRegistry(),
		Logger:  slogText(&logs),
	})
	if err != nil {
		t.Fatal(err)
	}
	l := newPipeListener()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()

	// An error response on a connection without CloseWrite and without an address.
	c := l.dial()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = io.WriteString(c, "CONNECT a.test:80 HTTP/1.1\r\nHost: a.test:80\r\n\r\n") }()
	if head := readResponseHead(t, bufio.NewReader(c)); head != "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" {
		t.Errorf("got %q", head)
	}
	_ = c.Close()

	// A tunnel whose client cannot half-close ends as a whole.
	c = l.dial()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = io.WriteString(c, "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n") }()
	if head := readResponseHead(t, bufio.NewReader(c)); !strings.HasPrefix(head, "HTTP/1.1 200 ") {
		t.Errorf("got %q", head)
	}
	_ = c.Close()

	_ = srv.Close()
	if err := <-served; !errors.Is(err, ErrServerClosed) {
		t.Errorf("Serve: %v", err)
	}
	if !strings.Contains(logs.String(), "accept failed") || strings.Contains(logs.String(), "too many") {
		t.Errorf("log %q", logs.String())
	}
}

func TestServeReturnsListenerError(t *testing.T) {
	srv, err := New(Config{Auth: auth.None{}, Dialer: dialFunc(nil), Metrics: metrics.NewRegistry()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	l := newPipeListener()
	l.failed = true
	_ = l.Close()
	if err := srv.Serve(l); !errors.Is(err, net.ErrClosed) {
		t.Errorf("got %v", err)
	}
}

func TestResponseWriter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name string
		do   func(w *responseWriter)
		head bool
		want string
	}{
		{"empty", func(*responseWriter) {}, false,
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"status and body", func(w *responseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "999")
			w.Header().Set("Transfer-Encoding", "chunked")
			w.Header()["bad header"] = []string{"x"}
			w.Header().Set("X-Split", "a\r\nInjected: 1")
			w.WriteHeader(http.StatusCreated)
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte("{}"))
		}, false,
			"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 2\r\nContent-Type: application/json\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\nX-Split: a  Injected: 1\r\n\r\n{}"},
		{"head", func(w *responseWriter) { _, _ = w.Write([]byte("body")) }, true,
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\nContent-Type: text/plain; charset=utf-8\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"1xx ignored", func(w *responseWriter) { w.WriteHeader(103); w.WriteHeader(202) }, false,
			"HTTP/1.1 202 Accepted\r\nConnection: close\r\nContent-Length: 0\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"invalid code", func(w *responseWriter) { w.WriteHeader(42) }, false,
			"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"not modified", func(w *responseWriter) { w.WriteHeader(304); _, _ = w.Write([]byte("x")) }, false,
			"HTTP/1.1 304 Not Modified\r\nConnection: close\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"too large", func(w *responseWriter) {
			w.Header().Set("X-Secret", "dropped")
			_, _ = w.Write(make([]byte, 8))
			if _, err := w.Write(make([]byte, 8)); err == nil {
				panic("no error")
			}
		}, false,
			"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\n\r\n"},
		{"keys differing in case", func(w *responseWriter) {
			w.Header()["x-a"] = []string{"1"}
			w.Header()["X-A"] = []string{"2"}
		}, false,
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\nDate: Fri, 02 Jan 2026 03:04:05 GMT\r\nX-A: 2\r\nX-A: 1\r\n\r\n"},
		{"own date", func(w *responseWriter) { w.Header().Set("Date", "yesterday") }, false,
			"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\nDate: yesterday\r\n\r\n"},
	}
	for _, c := range cases {
		w := &responseWriter{header: http.Header{}, max: 10}
		c.do(w)
		if got := string(w.bytes(c.head, now)); got != c.want {
			t.Errorf("%s:\ngot  %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestCountersFixedReasons(t *testing.T) {
	reg := metrics.NewRegistry()
	c := newCounters(reg)
	for _, r := range refuseReasons {
		if c.refused(r) != reg.CounterWith("relay_requests_refused_total", "", "reason", r) {
			t.Errorf("refused %s is not the registry's counter", r)
		}
	}
	for _, r := range closeReasons {
		if c.closed(r) != reg.CounterWith("relay_tunnels_closed_total", "", "reason", r) {
			t.Errorf("closed %s is not the registry's counter", r)
		}
	}
	for _, f := range []func(string) *metrics.Counter{c.refused, c.closed} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("unknown reason did not panic")
				}
			}()
			f("no_such_reason")
		}()
	}
}

func TestTrackConnRefusals(t *testing.T) {
	srv, err := New(Config{Auth: auth.None{}, Dialer: dialFunc(nil), Metrics: metrics.NewRegistry(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()
	if err := srv.trackConn(a); err != nil {
		t.Fatal(err)
	}
	if err := srv.trackConn(c); !errors.Is(err, errConnLimit) {
		t.Errorf("full: got %v", err)
	}
	srv.untrackConn(a)
	srv.wg.Done()
	_ = srv.Close()
	// Refused because the server is closing, not because it is full: not a connsRefused event.
	if err := srv.trackConn(c); !errors.Is(err, ErrServerClosed) {
		t.Errorf("closing: got %v", err)
	}
	if len(srv.connsPer.n) != 0 {
		t.Errorf("per-client slots leaked: %v", srv.connsPer.n)
	}
}
