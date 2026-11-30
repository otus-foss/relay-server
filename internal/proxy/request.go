package proxy

import (
	"bytes"
	"errors"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
)

var (
	// errMalformed answers 400.
	errMalformed = errors.New("proxy: malformed request")
	// errHeadTooLarge answers 400.
	errHeadTooLarge = errors.New("proxy: request head too large")
)

// maxHeaderFields bounds the number of header lines in one request head.
const maxHeaderFields = 100

// Request is a parsed request head.
type Request struct {
	Method string
	// Target is the request-target exactly as sent.
	Target string
	// Host is the value of the one Host header.
	Host string
	// Header holds every header but Host, with canonical keys.
	Header http.Header
	// ContentLength is -1 when the request has no Content-Length.
	ContentLength int64
}

// ParseRequest parses a request head: the request line and header lines, each ending in CRLF,
// followed by an empty line. It is strict: only HTTP/1.1, single spaces in the request line, no
// obs-fold, no bare CR or LF, no control characters, exactly one Host, at most one
// Content-Length, and no Transfer-Encoding (the relay never reads chunked bodies).
func ParseRequest(head []byte) (*Request, error) {
	body, ok := bytes.CutSuffix(head, []byte("\r\n\r\n"))
	if !ok {
		return nil, errMalformed
	}
	lines := strings.Split(string(body), "\r\n")
	if len(lines)-1 > maxHeaderFields {
		return nil, errMalformed
	}
	method, rest, ok1 := strings.Cut(lines[0], " ")
	target, version, ok2 := strings.Cut(rest, " ")
	if !ok1 || !ok2 || !isToken(method) || !isTarget(target) || version != "HTTP/1.1" {
		return nil, errMalformed
	}
	req := &Request{Method: method, Target: target, Header: http.Header{}, ContentLength: -1}
	hosts := 0
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !isToken(name) {
			return nil, errMalformed
		}
		value = strings.Trim(value, " \t")
		if !isFieldValue(value) {
			return nil, errMalformed
		}
		key := textproto.CanonicalMIMEHeaderKey(name)
		switch key {
		case "Host":
			hosts++
			req.Host = value
			continue
		case "Transfer-Encoding":
			return nil, errMalformed
		case "Content-Length":
			if req.ContentLength >= 0 {
				return nil, errMalformed
			}
			n, err := parseDigits(value, 18)
			if err != nil {
				return nil, errMalformed
			}
			req.ContentLength = n
		}
		req.Header[key] = append(req.Header[key], value)
	}
	if hosts != 1 || req.Host == "" {
		return nil, errMalformed
	}
	return req, nil
}

// ConnectTarget is the destination of a CONNECT request.
type ConnectTarget struct {
	// Host is a DNS name (possibly with one trailing dot) or an IP literal without brackets.
	Host string
	// Port is the port number; ParseConnectTarget only checks that it is a valid number.
	Port uint16
}

// ParseConnectTarget parses a CONNECT request-target in authority form: "name:port",
// "1.2.3.4:port" or "[v6]:port". Names must be LDH labels (underscores allowed, as some real
// hosts use them), each 1 to 63 characters, at most 253 characters in total without one
// optional trailing dot, and the last label must not be all digits (so "127.1" is never treated
// as a name or an address). The port must be 1 to 5 digits without a leading zero.
func ParseConnectTarget(target string) (ConnectTarget, error) {
	var host, port string
	if strings.HasPrefix(target, "[") {
		end := strings.IndexByte(target, ']')
		if end < 0 || !strings.HasPrefix(target[end+1:], ":") {
			return ConnectTarget{}, errMalformed
		}
		host, port = target[1:end], target[end+2:]
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Zone() != "" {
			return ConnectTarget{}, errMalformed
		}
	} else {
		i := strings.LastIndexByte(target, ':')
		if i < 0 {
			return ConnectTarget{}, errMalformed
		}
		host, port = target[:i], target[i+1:]
		if a, err := netip.ParseAddr(host); err == nil {
			if !a.Is4() {
				return ConnectTarget{}, errMalformed
			}
		} else if !isDNSName(host) {
			return ConnectTarget{}, errMalformed
		}
	}
	if len(port) > 1 && port[0] == '0' {
		return ConnectTarget{}, errMalformed
	}
	if _, err := parseDigits(port, 5); err != nil {
		return ConnectTarget{}, errMalformed
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return ConnectTarget{}, errMalformed
	}
	return ConnectTarget{Host: host, Port: uint16(n)}, nil
}

// parseDigits parses 1 to maxLen ASCII digits.
func parseDigits(s string, maxLen int) (int64, error) {
	if s == "" || len(s) > maxLen {
		return 0, errMalformed
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errMalformed
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

func isDNSName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !isLDH(c) {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// isLDH reports whether c may appear in a host name label. Underscores are allowed because some
// real hosts use them.
func isLDH(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// isToken reports whether s is an RFC 9110 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

// isTarget reports whether s is a non-empty run of visible ASCII.
func isTarget(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// isFieldValue allows visible ASCII, space, tab and obs-text, nothing else.
func isFieldValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// asciiEqualFold compares two strings ignoring ASCII case only. strings.EqualFold would also
// match non-ASCII look-alikes such as the Kelvin sign and "k".
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
