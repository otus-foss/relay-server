package proxyproto

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// HeaderTimeout bounds the wait for a trusted peer's header. A router sends it as soon as it has
// connected, so a few seconds is generous.
const HeaderTimeout = 5 * time.Second

// Listener wraps a TCP listener. A connection from a trusted peer must start with a header, and
// its RemoteAddr is the client address the header names. Connections from any other peer are
// passed through untouched: their bytes are not looked at, so a header from them reaches TLS and
// fails the handshake.
type Listener struct {
	net.Listener
	trusted []netip.Prefix
}

// NewListener returns a Listener that trusts the peers inside the given prefixes. The prefixes
// must hold unmapped addresses, as config.Config does.
func NewListener(l net.Listener, trusted []netip.Prefix) *Listener {
	return &Listener{Listener: l, trusted: trusted}
}

// Accept returns the next connection without reading from it, so a slow peer never holds up the
// accept loop. The header is read on the connection's first use.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); !ok || !Trusts(l.trusted, ta.AddrPort().Addr()) {
		return c, nil
	}
	return &conn{Conn: c}, nil
}

// Trusts reports whether addr lies inside one of the prefixes. The Listener uses it for each
// peer, and otus-relay healthcheck to decide whether to send LocalHeader.
func Trusts(trusted []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// conn reads the header before anything else happens on the connection: every method except
// Close and LocalAddr reads it first. That order holds whichever method the server calls first,
// so the header's read deadline is set and cleared before any deadline of the server's own. A
// connection whose header is missing or bad is closed, and every later call fails with ErrHeader.
type conn struct {
	net.Conn
	once   sync.Once
	remote net.Addr
	err    error
}

func (c *conn) header() error {
	c.once.Do(func() {
		c.remote = c.Conn.RemoteAddr()
		_ = c.Conn.SetReadDeadline(time.Now().Add(HeaderTimeout))
		src, err := ReadHeader(c.Conn)
		if err != nil {
			c.err = err
			_ = c.Close()
			return
		}
		_ = c.Conn.SetReadDeadline(time.Time{})
		if src.IsValid() {
			c.remote = net.TCPAddrFromAddrPort(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
		}
	})
	return c.err
}

func (c *conn) Read(b []byte) (int, error) {
	if err := c.header(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *conn) Write(b []byte) (int, error) {
	if err := c.header(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

// RemoteAddr returns the client address from the header, or the peer's own address for a LOCAL
// header or a failed one. The relay keys its limits by it.
func (c *conn) RemoteAddr() net.Addr {
	_ = c.header()
	return c.remote
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.header(); err != nil {
		return err
	}
	return c.Conn.SetDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	if err := c.header(); err != nil {
		return err
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	if err := c.header(); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(t)
}

// CloseWrite half-closes the TCP connection, as proxy.Server does after a final response.
func (c *conn) CloseWrite() error {
	if err := c.header(); err != nil {
		return err
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
