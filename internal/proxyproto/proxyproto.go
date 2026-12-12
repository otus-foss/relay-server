// Package proxyproto reads version 2 of the PROXY protocol, which a TLS router in front of the
// relay, such as Caddy with the layer4 app, sends before the client's bytes. The header tells
// the relay the client's real address, so limits stay per client when every connection arrives
// from the router.
//
// Only the binary version 2 is supported, and only from trusted peers: a header is the peer's
// word for the client address, and anyone who could send one could pick their own limit bucket.
// See https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt for the format.
//
// Privacy: errors are fixed strings and never hold an address.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

// signature starts every version 2 header. It cannot start a TLS record or an HTTP request.
var signature = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	// fixedLen is the signature, the version and command byte, the family byte and the length.
	fixedLen = len(signature) + 4

	// MaxDataLen caps the addresses and TLVs after the fixed part. Caddy sends 12 bytes for IPv4
	// and 36 for IPv6, without TLVs. The format allows 65535; nothing the relay trusts needs it.
	MaxDataLen = 512

	version2 = 0x2

	cmdLocal = 0x0
	cmdProxy = 0x1

	famInet  = 0x1
	famInet6 = 0x2

	protoStream = 0x1
)

// ErrHeader means the connection did not start with a valid version 2 header that the relay
// accepts. It never says more: the details would only help someone probing the listener.
var ErrHeader = errors.New("proxyproto: no valid PROXY v2 header")

// LocalHeader is a complete header with the command LOCAL: the sender speaks for itself, so the
// receiver keeps the connection's own address. otus-relay healthcheck sends it when it connects
// from an address the relay trusts.
var LocalHeader = append(signature[:], version2<<4|cmdLocal, 0, 0, 0)

// ReadHeader reads one header from r and nothing after it, so the bytes that follow stay in r.
// It returns the client's address and port for the command PROXY, and the zero AddrPort for
// LOCAL. Any other command, version, address family or transport is an error, and so is a header
// with more than MaxDataLen bytes of addresses and TLVs. TLVs are skipped.
func ReadHeader(r io.Reader) (netip.AddrPort, error) {
	var fixed [fixedLen]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return netip.AddrPort{}, ErrHeader
	}
	if [12]byte(fixed[:12]) != signature || fixed[12]>>4 != version2 {
		return netip.AddrPort{}, ErrHeader
	}
	cmd, fam := fixed[12]&0x0F, fixed[13]
	n := int(binary.BigEndian.Uint16(fixed[14:]))
	// Decide from the fixed part alone whether the header can be accepted, so a bad one is
	// refused at once instead of after waiting for and allocating up to MaxDataLen bytes.
	var addrLen int
	switch {
	case n > MaxDataLen:
		return netip.AddrPort{}, ErrHeader
	case cmd == cmdLocal:
		// The format tells receivers to ignore the family and addresses of a LOCAL header.
	case cmd != cmdProxy || fam&0x0F != protoStream:
		return netip.AddrPort{}, ErrHeader
	case fam>>4 == famInet:
		addrLen = 4
	case fam>>4 == famInet6:
		addrLen = 16
	default:
		return netip.AddrPort{}, ErrHeader
	}
	if cmd == cmdProxy && n < 2*addrLen+4 {
		return netip.AddrPort{}, ErrHeader
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return netip.AddrPort{}, ErrHeader
	}
	if cmd == cmdLocal {
		return netip.AddrPort{}, nil
	}
	return source(data[:addrLen], data[2*addrLen:]), nil
}

// source makes the source address and port from the address bytes and the two port fields,
// which hold the source port first.
func source(addr, ports []byte) netip.AddrPort {
	a, _ := netip.AddrFromSlice(addr)
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(ports))
}
