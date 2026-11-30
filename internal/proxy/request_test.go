package proxy

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	ok := []struct {
		head   string
		method string
		target string
		host   string
		cl     int64
	}{
		{"CONNECT img.example.com:443 HTTP/1.1\r\nHost: img.example.com:443\r\n\r\n", "CONNECT", "img.example.com:443", "img.example.com:443", -1},
		{"CONNECT a:443 HTTP/1.1\r\nhost:a:443\r\nProxy-Authorization: Bearer x\r\nX-Odd: caf\xc3\xa9\r\n\r\n", "CONNECT", "a:443", "a:443", -1},
		{"GET /healthz HTTP/1.1\r\nHost: relay\r\n\r\n", "GET", "/healthz", "relay", -1},
		{"POST /token-request HTTP/1.1\r\nHost: relay\r\nContent-Length: 259\r\n\r\n", "POST", "/token-request", "relay", 259},
		{"GET / HTTP/1.1\r\nHost:   spaced \t\r\nEmpty:\r\n\r\n", "GET", "/", "spaced", -1},
	}
	for _, c := range ok {
		r, err := ParseRequest([]byte(c.head))
		if err != nil {
			t.Errorf("%q: %v", c.head, err)
			continue
		}
		if r.Method != c.method || r.Target != c.target || r.Host != c.host || r.ContentLength != c.cl {
			t.Errorf("%q: got %+v", c.head, r)
		}
		if r.Header.Get("Host") != "" {
			t.Errorf("%q: Host left in Header", c.head)
		}
	}

	bad := []string{
		"",
		"\r\n\r\n",
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n",
		"CONNECT a:443 HTTP/1.1\nHost: a:443\n\n",
		"CONNECT a:443 HTTP/1.0\r\nHost: a:443\r\n\r\n",
		"CONNECT a:443 HTTP/2\r\nHost: a:443\r\n\r\n",
		"CONNECT  a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
		"CONNECT a:443  HTTP/1.1\r\nHost: a:443\r\n\r\n",
		"CONNECT a:443\r\nHost: a:443\r\n\r\n",
		"CON NECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
		"C(NNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
		"GET /\x7f HTTP/1.1\r\nHost: a\r\n\r\n",
		"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n",
		"CONNECT a:443 HTTP/1.1\r\n\r\n",                                   // no Host
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nHost: a:443\r\n\r\n",     // two Hosts
		"CONNECT a:443 HTTP/1.1\r\nHost:\r\n\r\n",                          // empty Host
		"CONNECT a:443 HTTP/1.1\r\nHost : a:443\r\n\r\n",                   // space before colon
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n folded\r\n\r\n",         // obs-fold
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nNoColon\r\n\r\n",         // no colon
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nX: a\x00b\r\n\r\n",       // NUL
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nX: a\rb\r\n\r\n",         // bare CR
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nX: a\nb\r\n\r\n",         // bare LF
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nX: a\x7fb\r\n\r\n",       // DEL
		"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\nX: y\r\n\r\n",        // empty line inside
		"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", // chunked
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1 2\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9999999999999999999\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\n" + strings.Repeat("X: y\r\n", maxHeaderFields) + "\r\n",
	}
	for _, h := range bad {
		if _, err := ParseRequest([]byte(h)); !errors.Is(err, errMalformed) {
			t.Errorf("%q: got %v", h, err)
		}
	}
}

func TestParseConnectTarget(t *testing.T) {
	ok := map[string]ConnectTarget{
		"img.example.com:443":                    {"img.example.com", 443},
		"IMG.Example.COM:443":                    {"IMG.Example.COM", 443},
		"img.example.com.:443":                   {"img.example.com.", 443},
		"a:443":                                  {"a", 443},
		"a-b.c_d.e1:443":                         {"a-b.c_d.e1", 443},
		"1.2.3.4:443":                            {"1.2.3.4", 443},
		"[2001:db8::1]:443":                      {"2001:db8::1", 443},
		"[::ffff:1.2.3.4]:443":                   {"::ffff:1.2.3.4", 443},
		"img.example.com:80":                     {"img.example.com", 80},
		"img.example.com:0":                      {"img.example.com", 0},
		"img.example.com:65535":                  {"img.example.com", 65535},
		"xn--bcher-kva.example:443":              {"xn--bcher-kva.example", 443},
		strings.Repeat("a.", 126) + "b:443":      {strings.Repeat("a.", 126) + "b", 443},
		strings.Repeat("a", 63) + ".example:443": {strings.Repeat("a", 63) + ".example", 443},
	}
	for in, want := range ok {
		got, err := ParseConnectTarget(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v, %v", in, got, err)
		}
	}
	bad := []string{
		"", ":443", "img.example.com", "img.example.com:", "img.example.com:https",
		"img.example.com:0443", "img.example.com:65536", "img.example.com:+443", "img.example.com:44 3",
		"img.example.com:4433333", "http://img.example.com:443", "img.example.com:443/",
		"user@img.example.com:443", "img..example.com:443", ".img.example.com:443",
		"img.example.com..:443", "-img.example.com:443", "img-.example.com:443", "im g.example:443",
		"img.exam%70le.com:443", "*.example.com:443", "127.1:443", "1.2.3.256:443", "1.2.3:443",
		"2001:db8::1:443", "[2001:db8::1]443", "[2001:db8::1:443", "[1.2.3.4]:443",
		"[fe80::1%25eth0]:443", "[fe80::1%eth0]:443", "[]:443", "[2001:db8::1]:",
		strings.Repeat("a.", 127) + "b:443", strings.Repeat("a", 64) + ".example:443",
		"caf\xc3\xa9.example:443",
	}
	for _, in := range bad {
		if _, err := ParseConnectTarget(in); !errors.Is(err, errMalformed) {
			t.Errorf("%q: got %v", in, err)
		}
	}
}

func TestReadHead(t *testing.T) {
	head, rest, err := readHead(strings.NewReader("CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n\x16\x03tail"), 8192)
	if err != nil {
		t.Fatal(err)
	}
	if string(head) != "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n" {
		t.Errorf("head %q", head)
	}
	if b, _ := io.ReadAll(rest); string(b) != "\x16\x03tail" {
		t.Errorf("rest %q", b)
	}

	// Exactly at the limit is fine, one byte over is not.
	exact := "GET / HTTP/1.1\r\nHost: a\r\nX: " + strings.Repeat("y", 100) + "\r\n\r\n"
	if _, _, err := readHead(strings.NewReader(exact), len(exact)); err != nil {
		t.Errorf("exact: %v", err)
	}
	if _, _, err := readHead(strings.NewReader(exact), len(exact)-1); !errors.Is(err, errHeadTooLarge) {
		t.Errorf("over: %v", err)
	}
	if _, _, err := readHead(strings.NewReader(strings.Repeat("x", 100)), 50); !errors.Is(err, errHeadTooLarge) {
		t.Errorf("long line: %v", err)
	}
	if _, _, err := readHead(strings.NewReader("GET / HTTP/1.1\r\n"), 8192); !errors.Is(err, io.EOF) {
		t.Errorf("short: %v", err)
	}
	// A bare LF ends the head, and the parser then refuses it.
	head, _, err = readHead(strings.NewReader("GET / HTTP/1.1\nHost: a\n\n"), 8192)
	if err != nil || !bytes.HasSuffix(head, []byte("\n\n")) {
		t.Errorf("bare LF: %q %v", head, err)
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte("CONNECT img.example.com:443 HTTP/1.1\r\nHost: img.example.com:443\r\nProxy-Authorization: PrivateToken token=\"abc\"\r\n\r\n"))
	f.Add([]byte("CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"))
	f.Add([]byte("POST /v1/token-batch HTTP/1.1\r\nHost: relay\r\nContent-Length: 2\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		head, _, err := readHead(bytes.NewReader(b), DefaultMaxHeadBytes)
		if err != nil {
			return
		}
		req, err := ParseRequest(head)
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if !isToken(req.Method) || !isTarget(req.Target) || req.Host == "" {
			t.Fatalf("accepted bad request line %+v", req)
		}
		for k, vs := range req.Header {
			if !isToken(k) {
				t.Fatalf("bad header name %q", k)
			}
			for _, v := range vs {
				if strings.ContainsAny(v, "\r\n\x00") {
					t.Fatalf("bad header value %q", v)
				}
			}
		}
		if req.Method == "CONNECT" {
			if tgt, err := ParseConnectTarget(req.Target); err == nil && tgt.Host == "" {
				t.Fatalf("empty host from %q", req.Target)
			}
		}
	})
}

func FuzzParseConnectTarget(f *testing.F) {
	for _, s := range []string{"img.example.com:443", "[2001:db8::1]:443", "1.2.3.4:443", "127.1:443", "a:0443"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tgt, err := ParseConnectTarget(s)
		if err != nil {
			return
		}
		// Whatever is accepted is a plain host the dialer can take and nothing else.
		if tgt.Host == "" || strings.ContainsAny(tgt.Host, "/@%[] \t\r\n\\") {
			t.Fatalf("accepted %q as host %q", s, tgt.Host)
		}
		if !strings.HasSuffix(s, ":"+itoa(int(tgt.Port))) {
			t.Fatalf("port mismatch %q %d", s, tgt.Port)
		}
	})
}

func itoa(n int) string {
	var b [8]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

func TestASCIIEqualFold(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"Img.Test:443", "img.test:443", true},
		{"", "", true},
		{"a", "ab", false},
		{"img.\u212aest:443", "img.kest:443", false},
		{"[2001:DB8::1]:443", "[2001:db8::1]:443", true},
		{"a-b", "a_b", false},
	}
	for _, c := range cases {
		if got := asciiEqualFold(c.a, c.b); got != c.want {
			t.Errorf("%q %q: %v", c.a, c.b, got)
		}
	}
}
