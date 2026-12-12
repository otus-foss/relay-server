package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// header builds a version 2 header: verCmd, fam, then data with its length.
func header(verCmd, fam byte, data []byte) []byte {
	b := append(signature[:], verCmd, fam)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data))) //nolint:gosec // tests keep data short.
	return append(b, data...)
}

// inet returns the address block for a PROXY header from src to dst.
func inet(src, dst netip.AddrPort) []byte {
	var b []byte
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, dst.Addr().AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, dst.Port())
}

var (
	src4 = netip.MustParseAddrPort("198.51.100.7:51000")
	dst4 = netip.MustParseAddrPort("203.0.113.1:443")
	src6 = netip.MustParseAddrPort("[2001:db8::7]:51000")
	dst6 = netip.MustParseAddrPort("[2001:db8::1]:443")
	// tlv is a PP2_TYPE_NOOP TLV of three bytes, which the parser skips.
	tlv = []byte{0x04, 0x00, 0x03, 1, 2, 3}
)

func TestReadHeader(t *testing.T) {
	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05}
	tests := []struct {
		name  string
		in    []byte
		want  netip.AddrPort
		valid bool
	}{
		{"IPv4", header(0x21, 0x11, inet(src4, dst4)), src4, true},
		{"IPv6", header(0x21, 0x21, inet(src6, dst6)), src6, true},
		{"IPv4 with a TLV", header(0x21, 0x11, append(inet(src4, dst4), tlv...)), src4, true},
		{"LOCAL", LocalHeader, netip.AddrPort{}, true},
		{"LOCAL with addresses", header(0x20, 0x11, inet(src4, dst4)), netip.AddrPort{}, true},
		{"LOCAL with an unknown family", header(0x20, 0x31, make([]byte, 216)), netip.AddrPort{}, true},
		{"LOCAL at the size limit", header(0x20, 0x00, make([]byte, MaxDataLen)), netip.AddrPort{}, true},

		{"empty", nil, netip.AddrPort{}, false},
		{"TLS instead", append(clientHello, make([]byte, 20)...), netip.AddrPort{}, false},
		{"version 1 text", []byte("PROXY TCP4 198.51.100.7 203.0.113.1 51000 443\r\n"), netip.AddrPort{}, false},
		{"bad signature", append([]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0B}, header(0x21, 0x11, inet(src4, dst4))[12:]...), netip.AddrPort{}, false},
		{"version 1 binary", header(0x11, 0x11, inet(src4, dst4)), netip.AddrPort{}, false},
		{"version 3", header(0x31, 0x11, inet(src4, dst4)), netip.AddrPort{}, false},
		{"unknown command", header(0x22, 0x11, inet(src4, dst4)), netip.AddrPort{}, false},
		{"UNSPEC family", header(0x21, 0x01, nil), netip.AddrPort{}, false},
		{"UNIX family", header(0x21, 0x31, make([]byte, 216)), netip.AddrPort{}, false},
		{"UDP over IPv4", header(0x21, 0x12, inet(src4, dst4)), netip.AddrPort{}, false},
		{"UNSPEC transport", header(0x21, 0x10, inet(src4, dst4)), netip.AddrPort{}, false},
		{"IPv4 addresses too short", header(0x21, 0x11, inet(src4, dst4)[:11]), netip.AddrPort{}, false},
		{"IPv6 family with IPv4 addresses", header(0x21, 0x21, inet(src4, dst4)), netip.AddrPort{}, false},
		{"truncated fixed part", header(0x21, 0x11, inet(src4, dst4))[:15], netip.AddrPort{}, false},
		{"truncated addresses", header(0x21, 0x11, inet(src4, dst4))[:20], netip.AddrPort{}, false},
		{"over the size limit", header(0x21, 0x11, append(inet(src4, dst4), make([]byte, MaxDataLen)...)), netip.AddrPort{}, false},
		{"LOCAL over the size limit", header(0x20, 0x00, make([]byte, MaxDataLen+1)), netip.AddrPort{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The bytes after the header must stay in the reader, for TLS.
			r := bytes.NewReader(append(bytes.Clone(tt.in), clientHello...))
			got, err := ReadHeader(r)
			if !tt.valid {
				if !errors.Is(err, ErrHeader) {
					t.Errorf("got %v, %v; want ErrHeader", got, err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %v, %v; want %v", got, err, tt.want)
			}
			if rest, _ := io.ReadAll(r); !bytes.Equal(rest, clientHello) {
				t.Errorf("bytes after the header: %x, want %x", rest, clientHello)
			}
		})
	}
}

func FuzzReadHeader(f *testing.F) {
	f.Add(header(0x21, 0x11, inet(src4, dst4)))
	f.Add(header(0x21, 0x21, append(inet(src6, dst6), tlv...)))
	f.Add(LocalHeader)
	f.Add([]byte("PROXY TCP4 198.51.100.7 203.0.113.1 51000 443\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		src, err := ReadHeader(r)
		if err != nil {
			if !errors.Is(err, ErrHeader) || src.IsValid() {
				t.Fatalf("error %v with address %v", err, src)
			}
			return
		}
		used := len(b) - r.Len()
		if used < fixedLen || used > fixedLen+MaxDataLen || !bytes.Equal(b[:12], signature[:]) {
			t.Fatalf("accepted %d bytes: %x", used, b[:used])
		}
		if src.IsValid() != (b[12] == 0x21) {
			t.Fatalf("command %#x gave address %v", b[12], src)
		}
	})
}

// listen returns a listener on loopback that trusts the given prefixes.
func listen(t *testing.T, trusted ...string) *Listener {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var ps []netip.Prefix
	for _, s := range trusted {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	l := NewListener(inner, ps)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// connect dials l, writes b, and returns the client side and the accepted server side.
func connect(t *testing.T, l net.Listener, b []byte) (client, server net.Conn) {
	t.Helper()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Write(b); err != nil {
		t.Fatal(err)
	}
	server, err = l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

func TestListenerTrustedPeer(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	payload := []byte("client hello")
	// Header and payload in one write, so they likely arrive in one segment.
	_, server := connect(t, l, append(header(0x21, 0x11, inet(src4, dst4)), payload...))
	if got := server.RemoteAddr().String(); got != src4.String() {
		t.Errorf("RemoteAddr = %s, want %s", got, src4)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(server, got); err != nil || !bytes.Equal(got, payload) {
		t.Errorf("payload = %q, %v", got, err)
	}
}

func TestListenerLocalKeepsPeer(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	client, server := connect(t, l, LocalHeader)
	if got, want := server.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("RemoteAddr = %s, want the peer %s", got, want)
	}
	// The header's read deadline is gone: a write and a read work as usual.
	if _, err := server.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	_ = server.SetWriteDeadline(time.Now().Add(time.Second))
	if cw, ok := server.(interface{ CloseWrite() error }); !ok || cw.CloseWrite() != nil {
		t.Error("CloseWrite failed")
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "ok" {
		t.Errorf("client read %q, %v", got, err)
	}
}

func TestListenerUntrustedPeerUntouched(t *testing.T) {
	l := listen(t, "192.0.2.0/24")
	in := header(0x21, 0x11, inet(src4, dst4))
	client, server := connect(t, l, in)
	if _, ok := server.(*conn); ok {
		t.Fatal("an untrusted peer's connection was wrapped")
	}
	if got, want := server.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("RemoteAddr = %s, want the peer %s", got, want)
	}
	got := make([]byte, len(in))
	if _, err := io.ReadFull(server, got); err != nil || !bytes.Equal(got, in) {
		t.Errorf("bytes = %x, %v; want the header unread", got, err)
	}
}

func TestListenerMissingHeaderCloses(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	// A trusted peer that speaks TLS straight away.
	client, server := connect(t, l, []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o', 0, 0, 0, 0, 0, 0})
	if got, want := server.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("RemoteAddr = %s, want the peer %s", got, want)
	}
	for name, err := range map[string]error{
		"Read":             func() error { _, err := server.Read(make([]byte, 1)); return err }(),
		"Write":            func() error { _, err := server.Write([]byte("x")); return err }(),
		"SetDeadline":      server.SetDeadline(time.Time{}),
		"SetReadDeadline":  server.SetReadDeadline(time.Time{}),
		"SetWriteDeadline": server.SetWriteDeadline(time.Time{}),
		"CloseWrite":       server.(interface{ CloseWrite() error }).CloseWrite(),
	} {
		if !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %v, want ErrHeader", name, err)
		}
	}
	// The relay closed the connection: the client sees the end.
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := client.Read(make([]byte, 1))
	if ne := net.Error(nil); err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Errorf("client read: %v, want the connection closed", err)
	}
}

func TestListenerSlowHeaderTimesOut(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for HeaderTimeout")
	}
	l := listen(t, "127.0.0.0/8")
	// Half a header, then nothing.
	_, server := connect(t, l, LocalHeader[:8])
	start := time.Now()
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, ErrHeader) {
		t.Errorf("Read: %v, want ErrHeader", err)
	}
	if d := time.Since(start); d < HeaderTimeout-time.Second || d > HeaderTimeout+2*time.Second {
		t.Errorf("gave up after %v, want about %v", d, HeaderTimeout)
	}
}

func TestTrusts(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("::1/128")}
	for addr, want := range map[string]bool{
		"172.17.0.1":        true,
		"::ffff:172.17.0.1": true,
		"::1":               true,
		"172.18.0.1":        false,
		"127.0.0.1":         false,
	} {
		if got := Trusts(trusted, netip.MustParseAddr(addr)); got != want {
			t.Errorf("Trusts(%s) = %v, want %v", addr, got, want)
		}
	}
}

// fixedOnly hands out the fixed part of a header and fails the test on any read after it.
type fixedOnly struct {
	t    *testing.T
	data []byte
}

func (r *fixedOnly) Read(b []byte) (int, error) {
	if len(r.data) == 0 {
		r.t.Error("read past the fixed part of a header the parser could already refuse")
		return 0, io.EOF
	}
	n := copy(b, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadHeaderRefusesFromTheFixedPart(t *testing.T) {
	for name, in := range map[string][]byte{
		"UNIX family":          header(0x21, 0x31, make([]byte, 216)),
		"unknown command":      header(0x2F, 0x11, make([]byte, MaxDataLen)),
		"datagram transport":   header(0x21, 0x12, inet(src4, dst4)),
		"IPv4 block too short": header(0x21, 0x11, make([]byte, 11)),
		"IPv6 block too short": header(0x21, 0x21, make([]byte, 35)),
		"over the size limit":  header(0x20, 0x00, make([]byte, MaxDataLen+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadHeader(&fixedOnly{t: t, data: in[:fixedLen]}); !errors.Is(err, ErrHeader) {
				t.Errorf("err = %v, want ErrHeader", err)
			}
		})
	}
}

func TestListenerMappedSourceIsIPv4(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	mapped := netip.AddrPortFrom(netip.AddrFrom16(src4.Addr().As16()), src4.Port())
	_, server := connect(t, l, header(0x21, 0x21, inet(mapped, dst6)))
	if got := server.RemoteAddr().String(); got != src4.String() {
		t.Errorf("RemoteAddr = %s, want the IPv4 address %s, so limits use its /32", got, src4)
	}
}

func TestListenerServerDeadlineFirst(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	_, server := connect(t, l, header(0x21, 0x11, inet(src4, dst4)))
	// The server's deadline comes first: the header is read before it, and the deadline is then
	// the server's own, not cleared by the header's.
	if err := server.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got := server.RemoteAddr().String(); got != src4.String() {
		t.Errorf("RemoteAddr = %s, want %s", got, src4)
	}
	start := time.Now()
	_, err := server.Read(make([]byte, 1))
	if ne := net.Error(nil); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Read: %v, want the server's timeout", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Read gave up after %v, want the server's 200ms deadline", d)
	}
}

func TestListenerCloseEndsAStalledHeader(t *testing.T) {
	l := listen(t, "127.0.0.0/8")
	_, server := connect(t, l, LocalHeader[:8])
	done := make(chan error, 1)
	go func() {
		_, err := server.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrHeader) {
			t.Errorf("Read: %v, want ErrHeader", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end the wait for the header, as relay shutdown needs")
	}
}
